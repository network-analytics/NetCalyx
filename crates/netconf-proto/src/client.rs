// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2025-present The NetGauze Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::capabilities::{Capability, NetconfVersion};
use crate::codec::{SshCodec, SshCodecError};
use crate::protocol::{
    Filter, GetSchemaFormat, Hello, NetConfMessage, Rpc, RpcOperation, RpcReply, RpcReplyContent,
    RpcResponse, WellKnownOperation, WellKnownRpcResponse,
};
use crate::xml_utils::ParsingError;
use futures_util::SinkExt;
use futures_util::stream::StreamExt;
use secrecy::ExposeSecret;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpSocket;
use tokio_util::codec::Framed;
use tracing::{debug, error, info, trace, warn};

/// SSH client handler to enable certain behaviors in the russh::client
/// at the moment, this is simple implementation that accepts connections to all
/// servers.
///
/// TODO: extend the handler to handle known hosts or host certs checks
#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub struct SshHandler {}

impl russh::client::Handler for SshHandler {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Don't check the server public key
        Ok(true)
    }
}

/// This error type encapsulates all possible errors that can occur when using
/// the NetConfSshClient.
#[derive(Debug, strum::Display)]
pub enum NetConfSshClientError {
    #[strum(to_string = "SSH connection error {0}")]
    SshError(russh::Error),

    #[strum(to_string = "SSH codec error {0}")]
    SshCodec(SshCodecError),

    #[strum(
        to_string = "Unexpected NETCONF message, expecting `{expected}` but received `{actual:?}`"
    )]
    UnexpectedMessage {
        expected: String,
        actual: NetConfMessage,
    },

    #[strum(
        to_string = "Session ID is not defined in the <hello> message received from the server"
    )]
    SessionIdIsNotDefined,

    #[strum(to_string = "Error in exchanging the <hello> message with the server: {0}")]
    HelloMessageError(String),

    #[strum(to_string = "Error in XML parsing the <rpc-reply> message: {0}")]
    ParsingError(ParsingError),
}

impl std::error::Error for NetConfSshClientError {}

impl From<SshCodecError> for NetConfSshClientError {
    fn from(err: SshCodecError) -> Self {
        NetConfSshClientError::SshCodec(err)
    }
}

impl From<russh::Error> for NetConfSshClientError {
    fn from(err: russh::Error) -> Self {
        NetConfSshClientError::SshError(err)
    }
}

impl From<ParsingError> for NetConfSshClientError {
    fn from(err: ParsingError) -> Self {
        NetConfSshClientError::ParsingError(err)
    }
}

impl From<io::Error> for NetConfSshClientError {
    fn from(err: io::Error) -> Self {
        NetConfSshClientError::SshError(russh::Error::IO(err))
    }
}

/// SSH authentication methods supported by the NetConfSshClient
///
/// TODO: add support for more authentication methods, such as SSH agent auth.
#[derive(Debug)]
pub enum SshAuth {
    /// Username/Password authentication
    Password {
        user: String,
        password: secrecy::SecretBox<String>,
    },
    /// UserName/Private key authentication
    Key {
        user: String,
        private_key: Arc<russh::keys::ssh_key::PrivateKey>,
    },
}

pub struct NetconfSshConnectConfig<H> {
    auth: SshAuth,
    peer_address: SocketAddr,
    local_address: Option<SocketAddr>,
    local_interface: Option<String>,
    announce_caps: HashSet<Capability>,
    handler: H,
    config: Arc<russh::client::Config>,
    /// Maximum buffered NETCONF message size (in bytes); defaults
    /// to [`crate::codec::DEFAULT_MAX_MESSAGE_SIZE`], override with
    /// [`NetconfSshConnectConfig::with_max_message_size`].
    max_message_size: usize,
}

impl<H: russh::client::Handler> NetconfSshConnectConfig<H> {
    pub fn new(
        auth: SshAuth,
        peer_address: SocketAddr,
        local_address: Option<SocketAddr>,
        local_interface: Option<String>,
        announce_caps: HashSet<Capability>,
        handler: H,
        config: Arc<russh::client::Config>,
    ) -> Self {
        Self {
            auth,
            peer_address,
            local_address,
            local_interface,
            announce_caps,
            handler,
            config,
            max_message_size: crate::codec::DEFAULT_MAX_MESSAGE_SIZE,
        }
    }

    /// Override the maximum buffered NETCONF message size (in bytes).
    /// Defaults to [`crate::codec::DEFAULT_MAX_MESSAGE_SIZE`].
    pub const fn with_max_message_size(mut self, max_message_size: usize) -> Self {
        self.max_message_size = max_message_size;
        self
    }

    pub const fn auth(&self) -> &SshAuth {
        &self.auth
    }

    pub const fn peer_address(&self) -> SocketAddr {
        self.peer_address
    }

    pub const fn local_address(&self) -> Option<SocketAddr> {
        self.local_address
    }

    pub fn local_interface(&self) -> Option<&str> {
        self.local_interface.as_deref()
    }

    pub const fn announce_caps(&self) -> &HashSet<Capability> {
        &self.announce_caps
    }

    pub const fn handler(&self) -> &H {
        &self.handler
    }

    pub fn config(&self) -> &russh::client::Config {
        self.config.as_ref()
    }

    pub const fn max_message_size(&self) -> usize {
        self.max_message_size
    }
}

pub async fn connect<H: russh::client::Handler + 'static>(
    config: NetconfSshConnectConfig<H>,
) -> Result<NetConfSshClient<russh::ChannelStream<russh::client::Msg>>, NetConfSshClientError>
where
    NetConfSshClientError: From<<H as russh::client::Handler>::Error>,
{
    let peer_addr = config.peer_address;
    let local_addr = config.local_address;

    // create a TCP socket and bind to a local address when it is set
    debug!("[{peer_addr}] Initiate TCP connection");
    let socket = if peer_addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // Sets the value for the `SO_BINDTODEVICE` option on this socket
    //
    // If a socket is bound to an interface, only packets received from that
    // particular interface are processed by the socket. Note that this only
    // works for some socket types, particularly `AF_INET` sockets.
    //
    // If `interface` is `None` or an empty string it removes the binding.
    // NOTE: SO_BINDTODEVICE must be set before calling bind().
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    if let Some(name) = config.local_interface {
        debug!("[{peer_addr}] Bind to network interface `{name}`");
        socket.bind_device(Some(name.as_bytes()))?
    }

    if let Some(mut local_addr) = local_addr {
        local_addr.set_port(0); // use any available port
        debug!("[{peer_addr}] Bind to local address `{local_addr}`");
        socket.bind(local_addr)?;
    }

    let stream = socket.connect(peer_addr).await?;

    // create an SSH session
    let mut session = russh::client::connect_stream(config.config, stream, config.handler).await?;
    debug!("[{peer_addr}] TCP connected");

    let (user, auth_result) = match &config.auth {
        SshAuth::Password { user, password } => {
            debug!("[{peer_addr}] Using password authentication for user `{user}`");
            (
                user,
                session
                    .authenticate_password(user, password.expose_secret())
                    .await?,
            )
        }
        SshAuth::Key { user, private_key } => {
            debug!("[{peer_addr}] Using private key authentication for user `{user}`");
            let private_key = russh::keys::PrivateKeyWithHashAlg::new(
                Arc::clone(private_key),
                session.best_supported_rsa_hash().await?.flatten(),
            );
            debug!(
                "[{peer_addr}] Negotiated private key and using `{}` hashing algorithm",
                private_key.algorithm()
            );
            (
                user,
                session.authenticate_publickey(user, private_key).await?,
            )
        }
    };
    if !auth_result.success() {
        error!("[{peer_addr}] Authentication failed");
        return Err(NetConfSshClientError::SshError(
            russh::Error::NotAuthenticated,
        ));
    }
    debug!(
        "[{peer_addr}] Authentication successful to `{user}@{}`, requesting the NETCONF subsystem",
        config.peer_address
    );
    let channel = session.channel_open_session().await?;
    channel.request_subsystem(true, "netconf").await?;
    info!(
        "[{peer_addr}] NETCONF subsystem connected to `{user}@{}`",
        config.peer_address
    );
    let stream = channel.into_stream();
    NetConfSshClient::connect(
        config.peer_address,
        stream,
        config.announce_caps,
        config.max_message_size,
    )
    .await
}

pub struct NetConfSshClient<T> {
    /// Address of NETCONF server
    peer: SocketAddr,

    /// Bidirectional channel to the NETCONF peer
    framed: Framed<T, SshCodec>,

    /// Capabilities announced by the NETCONF peer
    peer_caps: HashSet<Capability>,

    /// Session ID assigned by the NETCONF server
    session_id: u32,

    /// Keep track of the message IDs sent to the peer
    next_message_id: u32,
}

impl<T> NetConfSshClient<T> {
    pub const fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub const fn peer_caps(&self) -> &HashSet<Capability> {
        &self.peer_caps
    }

    pub const fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn inner(self) -> Framed<T, SshCodec> {
        self.framed
    }

    pub const fn next_message_id(&mut self) -> u32 {
        let ret = self.next_message_id;
        self.next_message_id += 1;
        ret
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> NetConfSshClient<T> {
    async fn exchange_hello(
        mut framed: Framed<T, SshCodec>,
        announce_caps: HashSet<Capability>,
    ) -> Result<(Framed<T, SshCodec>, u32, HashSet<Capability>), NetConfSshClientError> {
        // send a hello message with NETCONF base 1.1 capability to the peer
        // (NetCalyx does not support base 1.0 protocol)
        if !announce_caps.contains(&Capability::NetconfBase(NetconfVersion::V1_1)) {
            return Err(
                NetConfSshClientError::HelloMessageError("Client is not configured with the mandatory `urn:ietf:params:netconf:base:1.1` capability".to_string())
            );
        }
        if announce_caps.contains(&Capability::NetconfBase(NetconfVersion::V1_0)) {
            return Err(
                NetConfSshClientError::HelloMessageError("Client is configured with the `urn:ietf:params:netconf:base:1.0` capability which is not supported".to_string())
            );
        }
        // yield a bit before sending the hello to not block TCP channel
        tokio::task::yield_now().await;
        let hello = NetConfMessage::Hello(Hello::new(None, announce_caps));
        framed.send(hello).await?;

        let msg = framed.next().await.ok_or_else(|| {
            SshCodecError::IO(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "session closed".to_string(),
            ))
        })??;
        let received_hello = if let NetConfMessage::Hello(hello) = msg {
            hello
        } else {
            return Err(NetConfSshClientError::UnexpectedMessage {
                expected: "hello".to_string(),
                actual: msg,
            });
        };
        let session_id = received_hello
            .session_id()
            .ok_or_else(|| NetConfSshClientError::SessionIdIsNotDefined)?;
        let peer_caps = received_hello.capabilities().clone();
        Ok((framed, session_id, peer_caps))
    }

    /// Connect to a NETCONF server via SSH.
    /// The client can choose which NETCONF capabilities to announce to the
    /// server, the [NetconfVersion::V1_1] is required and
    /// [NetconfVersion::V1_0] is not allowed.
    ///
    /// `max_message_size` bounds the buffered message size (in bytes); use
    /// [`crate::codec::DEFAULT_MAX_MESSAGE_SIZE`] for the default.
    pub async fn connect(
        peer: SocketAddr,
        stream: T,
        announce_caps: HashSet<Capability>,
        max_message_size: usize,
    ) -> Result<Self, NetConfSshClientError> {
        let framed = Framed::new(stream, SshCodec::with_max_message_size(max_message_size));
        let (framed, session_id, peer_caps) = Self::exchange_hello(framed, announce_caps).await?;
        let next_message_id = 10110;
        Ok(Self {
            peer,
            framed,
            peer_caps,
            session_id,
            next_message_id,
        })
    }

    pub async fn rpc(
        &mut self,
        operation: RpcOperation,
    ) -> Result<Box<str>, NetConfSshClientError> {
        let message_id = self.next_message_id().to_string().into_boxed_str();
        let rpc = Rpc::new(message_id.clone(), operation);
        trace!(
            "[{}] Sending RPC Request with message id `{}` and payload `{rpc:?}`",
            self.peer, message_id
        );
        self.framed.send(NetConfMessage::Rpc(rpc)).await?;
        Ok(message_id)
    }

    pub async fn rpc_reply(&mut self) -> Result<RpcReply, NetConfSshClientError> {
        let msg = self.framed.next().await;
        trace!("[{}] Received NETCONF message: `{msg:?}`", self.peer);
        match msg {
            None => {
                warn!("[{}] Broken connection", self.peer);
                Err(NetConfSshClientError::SshError(russh::Error::IO(
                    io::Error::new(io::ErrorKind::BrokenPipe, "No response from the server"),
                )))
            }
            Some(Ok(NetConfMessage::RpcReply(reply))) => Ok(reply),
            Some(Ok(NetConfMessage::Hello(hello))) => {
                Err(NetConfSshClientError::UnexpectedMessage {
                    expected: "<rpc-reply>".to_string(),
                    actual: NetConfMessage::Hello(hello),
                })
            }
            Some(Ok(NetConfMessage::Rpc(rpc))) => Err(NetConfSshClientError::UnexpectedMessage {
                expected: "<rpc-reply>".to_string(),
                actual: NetConfMessage::Rpc(rpc),
            }),
            Some(Err(e)) => Err(e.into()),
        }
    }

    pub async fn close(mut self) -> Result<(), NetConfSshClientError> {
        let message_id = self.next_message_id.to_string().into_boxed_str();
        debug!(
            "[{}] sending close message RPC with id `{message_id}`",
            self.peer
        );
        self.framed
            .send(NetConfMessage::Rpc(Rpc::new(
                message_id,
                RpcOperation::Raw("<close-session/>".into()),
            )))
            .await?;
        let reply = self.rpc_reply().await?;
        if reply.reply().is_ok() {
            debug!("[{}] received ok response to close connection", self.peer);
        } else {
            warn!(
                "[{}] received unexpected response to close connection: {reply:?}",
                self.peer
            );
            return Err(NetConfSshClientError::UnexpectedMessage {
                expected: "ok".to_string(),
                actual: NetConfMessage::RpcReply(reply),
            });
        }
        self.framed.close().await?;
        info!("[{}] gracefully closed connection", self.peer);
        Ok(())
    }

    /// Issue a `<get-schema>` RPC ([RFC 6022]) for `(identifier, version)` in
    /// YANG format and return the schema text.
    ///
    /// [RFC 6022]: https://www.rfc-editor.org/rfc/rfc6022
    pub async fn get_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
    ) -> Result<Box<str>, NetConfSshClientError> {
        debug!(
            "[{}] Getting a schema with identifier `{identifier}` and version {version:?}",
            self.peer
        );
        let rpc = RpcOperation::WellKnown(WellKnownOperation::GetSchema {
            identifier: identifier.into(),
            version: version.map(Into::into),
            format: Some(GetSchemaFormat::Yang),
        });
        let message_id = self.rpc(rpc).await?;
        let rpc_reply = self.rpc_reply().await?;
        self.validate_message_id(&message_id, &rpc_reply)?;

        if let Some(RpcResponse::WellKnown(WellKnownRpcResponse::YangSchema { .. })) =
            rpc_reply.reply().responses()
        {
            // Some logic to unwrap the response without cloning the schema
            let reply_content: RpcReplyContent = rpc_reply.into();
            let rpc_response: RpcResponse =
                Into::<Option<RpcResponse>>::into(reply_content).unwrap();
            if let RpcResponse::WellKnown(WellKnownRpcResponse::YangSchema { schema }) =
                rpc_response
            {
                return Ok(schema);
            } else {
                unreachable!()
            }
        }
        Err(NetConfSshClientError::UnexpectedMessage {
            expected: "YANG schema".to_string(),
            actual: NetConfMessage::RpcReply(rpc_reply),
        })
    }

    /// Issue a `<get>` RPC ([RFC 6241]) with `filter` and return the content
    /// of the `<data>` element as raw XML.
    ///
    /// [RFC 6241]: https://www.rfc-editor.org/rfc/rfc6241
    pub async fn get(&mut self, filter: Filter) -> Result<Box<str>, NetConfSshClientError> {
        let message_id = self
            .rpc(RpcOperation::WellKnown(WellKnownOperation::Get { filter }))
            .await?;
        let rpc_reply = self.rpc_reply().await?;
        self.validate_message_id(&message_id, &rpc_reply)?;
        if let Some(RpcResponse::WellKnown(WellKnownRpcResponse::Data(_))) =
            rpc_reply.reply().responses()
        {
            // Some logic to unwrap the response without cloning the data
            let reply_content: RpcReplyContent = rpc_reply.into();
            let rpc_response: RpcResponse =
                Into::<Option<RpcResponse>>::into(reply_content).unwrap();
            if let RpcResponse::WellKnown(WellKnownRpcResponse::Data(data)) = rpc_response {
                trace!("[{}] Raw <get> response: `{data}`", self.peer);
                return Ok(data);
            } else {
                unreachable!()
            }
        }
        Err(NetConfSshClientError::UnexpectedMessage {
            expected: "<data>".to_string(),
            actual: NetConfMessage::RpcReply(rpc_reply),
        })
    }

    /// Helper to validate message ID matches between request and reply
    fn validate_message_id(
        &self,
        expected_id: &str,
        reply: &RpcReply,
    ) -> Result<(), NetConfSshClientError> {
        let received_id = reply.message_id().unwrap_or(expected_id);
        if expected_id != received_id {
            Err(NetConfSshClientError::UnexpectedMessage {
                expected: format!("<rpc-reply message-id=\"{expected_id}\">"),
                actual: NetConfMessage::RpcReply(reply.clone()),
            })
        } else {
            Ok(())
        }
    }
}
