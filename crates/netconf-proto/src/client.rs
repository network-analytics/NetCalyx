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

use crate::YANG_LIBRARY_AUGMENTED_BY_MODULE;
use crate::capabilities::{Capability, NetconfVersion};
use crate::codec::{SshCodec, SshCodecError};
use crate::protocol::{
    Filter, GetSchemaFormat, Hello, NetConfMessage, Rpc, RpcOperation, RpcReply, RpcReplyContent,
    RpcResponse, WellKnownOperation, WellKnownRpcResponse,
};
use crate::xml_utils::{ParsingError, XmlDeserialize};
use crate::yang_module_cache::{ModuleFetch, YangModuleCache};
use crate::yang_push::SUBSCRIBED_NOTIFICATIONS_NS;
use crate::yang_push::filters::Filters;
use crate::yang_push::subscription::{DatastoreSelectionFilterObjects, Subscription, Target};
use crate::yang_push::types::SubscriptionId;
use crate::yanglib::{
    BackwardCompatibilityChecker, DependencyError, ImportOnlyModule, Module, ModuleSetBuilder,
    Submodule, YangLibrary,
};
use crate::yangparser::extract_yang_dependencies;
use futures_util::SinkExt;
use futures_util::stream::StreamExt;
use quick_xml::NsReader;
use secrecy::ExposeSecret;
use std::collections::{HashMap, HashSet, VecDeque};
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

    #[strum(to_string = "Encountered an error while parsing YANG Module {name}: {error}")]
    YangSchemaParsingError { name: String, error: String },

    #[strum(to_string = "Error computing the YANG dependency graph {0}")]
    DependencyError(DependencyError),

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
    module_cache: YangModuleCache,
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
            module_cache: YangModuleCache::new(),
        }
    }

    /// Override the maximum buffered NETCONF message size (in bytes).
    /// Defaults to [`crate::codec::DEFAULT_MAX_MESSAGE_SIZE`].
    pub const fn with_max_message_size(mut self, max_message_size: usize) -> Self {
        self.max_message_size = max_message_size;
        self
    }

    pub fn with_module_cache(mut self, module_cache: YangModuleCache) -> Self {
        self.module_cache = module_cache;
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
        config.module_cache,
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

    /// Cache peer's YANG Library
    yang_library: Option<Arc<YangLibrary>>,

    /// Cache configured YANG-Push filters on the device, this is used to avoid
    /// making multiple requests to the device to get the filters when
    /// processing multiple subscriptions
    yang_push_filters: Option<Filters>,

    /// Global YANG module cache shared across all sessions that use the same
    /// [`YangModuleCache`] instance. Populated transparently by
    /// [`get_yang_module`](Self::get_yang_module); callers see no difference.
    module_cache: YangModuleCache,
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

    pub fn yang_library(&self) -> Option<Arc<YangLibrary>> {
        self.yang_library.as_ref().map(Arc::clone)
    }

    pub fn module_cache(&self) -> &YangModuleCache {
        &self.module_cache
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
        module_cache: YangModuleCache,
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
            yang_library: None,
            yang_push_filters: None,
            module_cache,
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

    /// Fetch a YANG module from the device via the NETCONF `get-schema` RPC,
    /// consulting the shared module cache first.
    ///
    /// Caching requires a `version`: the shared cache is keyed by
    /// `(name, revision)`, so only modules that carry a revision are cached.
    /// When `version` is `Some`, a cache hit skips the RPC entirely and a miss
    /// populates the cache for all future calls.  When `version` is `None` the
    /// module is fetched straight from the device on every call, bypassing the
    /// cache.
    ///
    /// Concurrent fetches of the same `(name, revision)` across sessions are
    /// de-duplicated via [`YangModuleCache::begin_fetch`]: only one session
    /// (the leader) issues the RPC while the others await its result. This is
    /// sound because a given `(name, revision)` identifies stable content
    /// regardless of which device served it ([RFC 7950] §11).
    ///
    /// [RFC 7950]: https://www.rfc-editor.org/rfc/rfc7950
    pub async fn get_yang_module(
        &mut self,
        name: &str,
        version: Option<&str>,
    ) -> Result<Arc<str>, NetConfSshClientError> {
        // Unversioned modules are never cached; fetch straight from the device.
        let Some(version) = version else {
            return self.fetch_module_rpc(name, None).await;
        };

        // `module_cache` is a cheap-to-clone handle; clone it so the fetch
        // below can borrow `&mut self` without conflicting with the
        // cache borrow.
        let cache = self.module_cache.clone();
        loop {
            match cache.begin_fetch(name, version) {
                ModuleFetch::Cached(cached) => {
                    trace!(
                        "[{}] yang module cache hit for `{name}` revision {version}",
                        self.peer
                    );
                    return Ok(cached);
                }
                ModuleFetch::Wait(waiter) => {
                    trace!(
                        "[{}] awaiting in-flight fetch for `{name}` revision {version}",
                        self.peer
                    );
                    if let Some(text) = waiter.wait().await {
                        return Ok(text);
                    }
                    // The leader failed; retry — we become a new leader or
                    // waiter.
                    debug!(
                        "[{}] leader fetch for `{name}` revision {version} failed, retrying",
                        self.peer
                    );
                }
                ModuleFetch::Lead(lease) => {
                    // We are the leader: perform the RPC.
                    // On success publish the text to waiters;
                    // on error the lease drops, freeing them.
                    let text = self.fetch_module_rpc(name, Some(version)).await?;
                    lease.fulfil(Arc::clone(&text));
                    return Ok(text);
                }
            }
        }
    }

    /// Issue a `get-schema` RPC for `(name, version)` and return the raw module
    /// text. This talks to the device directly and does not touch the cache.
    async fn fetch_module_rpc(
        &mut self,
        name: &str,
        version: Option<&str>,
    ) -> Result<Arc<str>, NetConfSshClientError> {
        debug!(
            "[{}] Getting a YANG module with name `{name}` and version {version:?}",
            self.peer
        );
        let rpc = RpcOperation::WellKnown(WellKnownOperation::GetSchema {
            identifier: name.into(),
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
                return Ok(Arc::from(schema.as_ref()));
            } else {
                unreachable!()
            }
        }
        Err(NetConfSshClientError::UnexpectedMessage {
            expected: "YANG schema".to_string(),
            actual: NetConfMessage::RpcReply(rpc_reply),
        })
    }

    /// Get the YANG Library of the device.
    ///
    /// Caching is used to avoid multiple requests to the device.
    pub async fn get_yang_library(&mut self) -> Result<Arc<YangLibrary>, NetConfSshClientError> {
        // Return cached version if any
        if let Some(lib) = self.yang_library() {
            return Ok(lib);
        }
        let message_id = self
            .rpc(RpcOperation::WellKnown(WellKnownOperation::GetYangLibrary))
            .await?;
        let rpc_reply = self.rpc_reply().await?;
        self.validate_message_id(&message_id, &rpc_reply)?;
        if let Some(RpcResponse::WellKnown(WellKnownRpcResponse::YangLibrary { .. })) =
            rpc_reply.reply().responses()
        {
            // Some logic to unwrap the response without cloning the response
            let reply_content: RpcReplyContent = rpc_reply.into();
            let rpc_response: RpcResponse =
                Into::<Option<RpcResponse>>::into(reply_content).unwrap();
            if let RpcResponse::WellKnown(WellKnownRpcResponse::YangLibrary(library)) = rpc_response
            {
                return Ok(library);
            } else {
                unreachable!()
            }
        }
        Err(NetConfSshClientError::UnexpectedMessage {
            expected: "YANG Library".to_string(),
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

    /// Recursively load the dependency graph from a list of seed YANG modules,
    /// then connect to the Device via NETCONF to load all the dependencies,
    /// including the imports/include and  modules that deviate or augment any
    /// of the modules in the dependency graph.
    ///
    /// The returned library omits `augmented-by` entries and the
    /// `ietf-yang-library-augmentedby` module.
    pub async fn load_from_modules(
        &mut self,
        seed: &[&str],
        checker: &impl BackwardCompatibilityChecker,
    ) -> Result<(YangLibrary, HashMap<Box<str>, Box<str>>), NetConfSshClientError> {
        let default_name: Box<str> = "ALL".into();

        let mut builder = ModuleSetBuilder::new(default_name.clone());
        let mut to_process: VecDeque<ModuleType> = VecDeque::new();
        let mut visited: HashSet<String> = HashSet::new();

        // Get YANG Library once
        let yang_lib = self.get_yang_library().await?;

        // Add seed modules to the process queue
        for name in seed {
            if let Some(module) = yang_lib.find_module(name) {
                to_process.push_back(ModuleType::Full(module.clone()));
            } else if let Some(module) = yang_lib.find_import_module(name) {
                for module in module {
                    to_process.push_back(ModuleType::ImportOnly(module.clone()));
                }
            } else {
                Err(NetConfSshClientError::DependencyError(
                    DependencyError::ModuleNotFound {
                        module_name: (*name).into(),
                    },
                ))?;
            }
        }

        // Process modules breadth-first
        while let Some(module) = to_process.pop_front() {
            // Skip if already processed
            if visited.contains(module.name()) {
                continue;
            }
            visited.insert(module.name().to_string());

            // Fetch the YANG schema
            let schema = self
                .get_yang_module(module.name(), module.revision())
                .await?;
            // Parse dependencies from schema
            let deps = extract_yang_dependencies(&schema).map_err(|error| {
                NetConfSshClientError::YangSchemaParsingError {
                    name: module.name().to_string(),
                    error,
                }
            })?;

            // Add imports
            for import in &deps.imports {
                if let Some(dep_module) = yang_lib.find_module(&import.module_name) {
                    if !visited.contains(dep_module.name()) {
                        to_process.push_back(ModuleType::Full(dep_module.clone()));
                    }
                } else if let Some(dep_modules) = yang_lib.find_import_module(&import.module_name) {
                    for dep_module in dep_modules {
                        if !visited.contains(dep_module.name()) {
                            to_process.push_back(ModuleType::ImportOnly(dep_module.clone()));
                        }
                    }
                } else {
                    warn!(
                        peer = %self.peer,
                        module = module.name(),
                        import = import.module_name,
                        import_revision = ?import.revision_date,
                        "imported module not found in YANG Library, skipping it"
                    );
                }
            }

            // Add includes
            for include in &deps.includes {
                if let Some(dep_module) = yang_lib.find_module(&include.submodule_name) {
                    if !visited.contains(dep_module.name()) {
                        to_process.push_back(ModuleType::Full(dep_module.clone()));
                    }
                } else if let Some(dep_module) = yang_lib.find_submodule(&include.submodule_name) {
                    if visited.contains(dep_module.name()) {
                        continue;
                    }
                    if matches!(module, ModuleType::Full(_))
                        || matches!(module, ModuleType::FullSubmodule(_, _))
                    {
                        to_process.push_back(ModuleType::FullSubmodule(
                            module.name().into(),
                            dep_module.clone(),
                        ));
                    } else {
                        to_process.push_back(ModuleType::ImportOnlySubmodule(
                            module.name().into(),
                            dep_module.clone(),
                        ));
                    }
                } else {
                    warn!(
                        peer = %self.peer,
                        module = module.name(),
                        include = include.submodule_name,
                        include_revision = ?include.revision_date,
                        "included submodule not found in YANG Library, skipping it"
                    );
                }
            }

            // Add deviations
            for deviation_name in module.deviations() {
                if let Some(dev_module) = yang_lib.find_module(deviation_name)
                    && !visited.contains(dev_module.name())
                {
                    to_process.push_back(ModuleType::Full(dev_module.clone()));
                }
            }

            // Add augmentations
            for augmentation_name in module.augmented_by() {
                // `YANG_LIBRARY_AUGMENTED_BY_MODULE` describes yang-library
                // data,  not needed to validate instance data
                if augmentation_name.as_ref() == YANG_LIBRARY_AUGMENTED_BY_MODULE {
                    continue;
                }
                if let Some(augmented_by) = yang_lib.find_module(augmentation_name)
                    && !visited.contains(augmented_by.name())
                {
                    to_process.push_back(ModuleType::Full(augmented_by.clone()));
                }
            }
            match module {
                ModuleType::Full(module) => {
                    // augmented-by is only used above to discover modules,
                    // but is not needed for libyang context loading:
                    // dropping it keeps the library loadable regardless of
                    // libyang's built-in augmentedby revision.
                    builder
                        .add_module(
                            module.without_augmented_by(),
                            Box::from(schema.as_ref()),
                            checker,
                        )
                        .map_err(NetConfSshClientError::DependencyError)?;
                }
                ModuleType::FullSubmodule(module_name, submodule) => {
                    builder
                        .add_submodule_for_module(
                            module_name.as_ref(),
                            submodule,
                            Box::from(schema.as_ref()),
                            checker,
                        )
                        .map_err(NetConfSshClientError::DependencyError)?;
                }
                ModuleType::ImportOnly(module) => {
                    builder
                        .add_import_only_module(module, Box::from(schema.as_ref()), checker)
                        .map_err(NetConfSshClientError::DependencyError)?;
                }
                ModuleType::ImportOnlySubmodule(module_name, submodule) => {
                    builder
                        .add_submodule_for_import_only_module(
                            module_name.as_ref(),
                            submodule,
                            Box::from(schema.as_ref()),
                            checker,
                        )
                        .map_err(NetConfSshClientError::DependencyError)?;
                }
            }
        }

        let (yang_lib, schemas) = builder.build_yang_lib();
        Ok((yang_lib, schemas))
    }

    pub async fn get_yang_push_filters(&mut self) -> Result<Filters, NetConfSshClientError> {
        if let Some(filters) = self.yang_push_filters.as_ref() {
            debug!("[{}] Serving YANG-Push filters from the cache", self.peer);
            return Ok(filters.clone());
        }
        debug!(
            "[{}] Requesting YANG-Push filters from the device",
            self.peer
        );
        let message_id = self
            .rpc(RpcOperation::WellKnown(WellKnownOperation::Get {filter: Filter::Subtree(
                    r#"<filters xmlns="urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications" />"#.into(),
            )}))
            .await?;
        let rpc_reply = self.rpc_reply().await?;
        self.validate_message_id(&message_id, &rpc_reply)?;
        if let Some(RpcResponse::WellKnown(WellKnownRpcResponse::Data(data))) =
            rpc_reply.reply().responses()
        {
            trace!("[{}] Raw <get> response for filters: `{data}`", self.peer);

            let mut reader = NsReader::from_str(data);
            reader.config_mut().trim_text(true);
            let mut parser = crate::xml_utils::XmlParser::new(reader)?;
            let filters = Filters::xml_deserialize(&mut parser)?;

            trace!("[{}] Parsed filters: {filters:?}", self.peer);
            return Ok(filters);
        }
        Err(NetConfSshClientError::UnexpectedMessage {
            expected:
                r#"<filters xmlns="urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications">"#
                    .to_string(),
            actual: NetConfMessage::RpcReply(rpc_reply),
        })
    }

    pub async fn get_yang_push_subscription_by_id(
        &mut self,
        id: SubscriptionId,
    ) -> Result<Subscription, NetConfSshClientError> {
        debug!(
            "[{}] Requesting YANG-Push subscription by id `{id}`",
            self.peer
        );
        let message_id = self
            .rpc(RpcOperation::WellKnown(WellKnownOperation::Get {filter: Filter::Subtree(
                format!(r#"<subscriptions xmlns="urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications">
                  <subscription>
                    <id>{id}</id>
                  </subscription>
                </subscriptions>"#).into(),
            )}))
            .await?;
        let rpc_reply = self.rpc_reply().await?;
        self.validate_message_id(&message_id, &rpc_reply)?;

        if let Some(RpcResponse::WellKnown(WellKnownRpcResponse::Data(data))) =
            rpc_reply.reply().responses()
        {
            trace!(
                "[{}] Raw <get> response for subscription {id}: `{data}`",
                self.peer
            );
            // Parse the response streams if any returned, filters if any
            // returned and then the subscription details
            let mut reader = NsReader::from_str(data);
            reader.config_mut().trim_text(true);
            let mut parser = crate::xml_utils::XmlParser::new(reader)?;
            let subscription = if parser.is_tag(Some(SUBSCRIBED_NOTIFICATIONS_NS), "subscriptions")
            {
                parser.open(Some(SUBSCRIBED_NOTIFICATIONS_NS), "subscriptions")?;
                let mut subscription = Subscription::xml_deserialize(&mut parser)?;
                trace!(
                    "[{}] Parsed subscription {id} before target-by-reference resolution: {subscription:?}",
                    self.peer
                );
                if let Target::Datastore(datastore_target) = &mut subscription.target
                    && let DatastoreSelectionFilterObjects::ByReference(name) =
                        &datastore_target.selection
                {
                    let filters = self.get_yang_push_filters().await?;
                    if let Some(target_filter) = filters.selection_filters.get(name).cloned() {
                        debug!(
                            "[{}] Replacing target by reference {name} for subscription {id} to be by value {:?}",
                            self.peer, target_filter.filter_spec
                        );
                        datastore_target.selection =
                            DatastoreSelectionFilterObjects::WithInSubscription(
                                target_filter.filter_spec,
                            );
                    }
                }
                parser.close()?;
                trace!(
                    "[{}] Final subscription {id}: target={:?} module_version={:?} yang_library_content_id={:?}",
                    self.peer,
                    subscription.target,
                    subscription.module_version,
                    subscription.yang_library_content_id
                );
                subscription
            } else {
                return Err(NetConfSshClientError::ParsingError(
                    ParsingError::WrongToken {
                        expecting: "subscriptions".to_string(),
                        found: parser.peek().clone().into_owned(),
                    },
                ));
            };
            return Ok(subscription);
        }
        Err(NetConfSshClientError::UnexpectedMessage {
            expected: r#"<subscriptions xmlns="urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications">"#.to_string(),
            actual: NetConfMessage::RpcReply(rpc_reply),
        })
    }
}

#[derive(Debug, Eq, PartialEq, Clone)]
enum ModuleType {
    Full(Module),
    FullSubmodule(Box<str>, Submodule),
    ImportOnly(ImportOnlyModule),
    ImportOnlySubmodule(Box<str>, Submodule),
}
impl ModuleType {
    const fn name(&self) -> &str {
        match self {
            ModuleType::Full(module) => module.name(),
            ModuleType::FullSubmodule(_, submodule) => submodule.name(),
            ModuleType::ImportOnly(module) => module.name(),
            ModuleType::ImportOnlySubmodule(_, submodule) => submodule.name(),
        }
    }

    fn revision(&self) -> Option<&str> {
        match self {
            ModuleType::Full(module) => module.revision(),
            ModuleType::FullSubmodule(_, submodule) => submodule.revision(),
            ModuleType::ImportOnly(module) => module.revision(),
            ModuleType::ImportOnlySubmodule(_, submodule) => submodule.revision(),
        }
    }

    const fn deviations(&self) -> &[Box<str>] {
        match self {
            ModuleType::Full(module) => module.deviations(),
            ModuleType::FullSubmodule(_, _) => &[],
            ModuleType::ImportOnly(_) => &[],
            ModuleType::ImportOnlySubmodule(_, _) => &[],
        }
    }

    const fn augmented_by(&self) -> &[Box<str>] {
        match self {
            ModuleType::Full(module) => module.augmented_by(),
            ModuleType::FullSubmodule(_, _) => &[],
            ModuleType::ImportOnly(_) => &[],
            ModuleType::ImportOnlySubmodule(_, _) => &[],
        }
    }
}
