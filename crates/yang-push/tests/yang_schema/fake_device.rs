// Copyright (C) 2026-present The NetCalyx Authors.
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

//! A deliberately naive fake NETCONF device behind a real russh SSH server.
//!
//! Requests are recognised by the namespace and local name of their elements
//! (so any protocol-correct encoding works) and answered from canned data; it
//! only knows what the YANG schema actor asks for (YANG library, `get-schema`,
//! subscriptions, filters, `close-session`). It records every request so tests
//! can assert exactly what crossed the wire.

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::{AbortHandle, JoinHandle};

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const MONITORING_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const SN_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";
const YP_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";
const YPR_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push-revision";
const DS_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-datastores";
const YANG_LIBRARY_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
const NMDA_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-nmda";
const EOM: &str = "]]>]]>";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Poll `cond` every 5ms until it holds; panic after `timeout`.
pub async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for a condition"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// ---------------------------------------------------------------------------
// requests, faults
//
// Every request is classified as an [`RpcKind`] and logged, then answered.
// To make the device misbehave, add [`FaultRule`]s with
// [`FakeDevice::with_fault`]: for each request the rules are tried in the
// order they were added, and the first one whose [`RpcMatcher`] matches and
// that has uses left applies its [`Fault`] instead of the normal reply. Rules
// are shared by every session of the device, so `FaultRule::times(.., 1)`
// fires once across all sessions (e.g. only the first fetch attempt fails).
// Faulted requests are still logged.
// ---------------------------------------------------------------------------

/// What a request asks for, as recorded in the device log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcKind {
    GetYangLibrary,
    GetSchema {
        identifier: String,
        version: Option<String>,
    },
    GetSubscription {
        id: Option<u32>,
    },
    GetFilters,
    CloseSession,
    Other(String),
}

/// Selects the requests a [`FaultRule`] applies to, and the requests counted
/// by [`FakeDevice::count`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum RpcMatcher {
    GetYangLibrary,
    /// Any `<get-schema>`.
    GetSchema,
    /// A `<get-schema>` for this module, whatever the revision.
    GetSchemaNamed(String),
    GetSubscription,
    GetFilters,
    CloseSession,
}

impl RpcMatcher {
    fn matches(&self, kind: &RpcKind) -> bool {
        match (self, kind) {
            (Self::GetYangLibrary, RpcKind::GetYangLibrary)
            | (Self::GetSchema, RpcKind::GetSchema { .. })
            | (Self::GetSubscription, RpcKind::GetSubscription { .. })
            | (Self::GetFilters, RpcKind::GetFilters)
            | (Self::CloseSession, RpcKind::CloseSession) => true,
            (Self::GetSchemaNamed(name), RpcKind::GetSchema { identifier, .. }) => {
                name == identifier
            }
            _ => false,
        }
    }
}

/// A latch that lets [`Fault::Hold`] replies through once released; it stays
/// open, so the order of release and arrival does not matter.
#[derive(Debug, Clone, Default)]
pub struct Gate(Arc<tokio::sync::watch::Sender<bool>>);

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn release(&self) {
        self.0.send_replace(true);
    }
    async fn passed(&self) {
        let _ = self.0.subscribe().wait_for(|open| *open).await;
    }
}

/// How the device misbehaves on a matching request.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Reply with an `<rpc-error>` of type `application`, severity `error`,
    /// this `<error-tag>` and this `<error-message>`.
    RpcError { tag: String, message: String },
    /// Reply normally once the gate is released.
    Hold(Gate),
    /// Never reply; drain input until the client goes away.
    Hang,
    /// Close the session without replying.
    Disconnect,
}

/// A [`Fault`] to apply to the requests selected by an [`RpcMatcher`],
/// either on every match ([`FaultRule::always`]) or on the next `n` matches
/// only ([`FaultRule::times`]), counted across all sessions.
#[derive(Debug, Clone)]
pub struct FaultRule {
    matcher: RpcMatcher,
    fault: Fault,
    remaining: Option<u32>,
}

impl FaultRule {
    pub fn always(matcher: RpcMatcher, fault: Fault) -> Self {
        Self {
            matcher,
            fault,
            remaining: None,
        }
    }
    pub fn times(matcher: RpcMatcher, fault: Fault, times: u32) -> Self {
        Self {
            matcher,
            fault,
            remaining: Some(times),
        }
    }
}

// ---------------------------------------------------------------------------
// device
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub opened: usize,
    pub hello_completed: usize,
    pub ended: usize,
    pub active: usize,
}

#[derive(Debug, Default)]
struct State {
    yang_library: Option<String>,
    /// name -> revision -> text
    schemas: HashMap<String, BTreeMap<Option<String>, String>>,
    subscriptions: BTreeMap<u32, String>,
    filters: Option<String>,
    silent_hello: bool,
    /// Split every reply into chunks of at most this many bytes, each written
    /// (and flushed) on its own.
    chunk_size: Option<usize>,
    faults: Vec<FaultRule>,
    log: Vec<RpcKind>,
    sessions: SessionStats,
}

/// Scriptable device state; clones share it.
#[derive(Debug, Clone, Default)]
pub struct FakeDevice(Arc<Mutex<State>>);

impl FakeDevice {
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.0)
    }

    pub fn with_yang_library(self, xml: String) -> Self {
        self.state().yang_library = Some(xml);
        self
    }
    pub fn add_schema(&self, name: &str, revision: Option<&str>, text: String) {
        self.state()
            .schemas
            .entry(name.into())
            .or_default()
            .insert(revision.map(Into::into), text);
    }
    /// `xml` is a single `<subscription>` element.
    pub fn add_subscription(&self, id: u32, xml: String) {
        self.state().subscriptions.insert(id, xml);
    }
    pub fn with_filters(self, xml: String) -> Self {
        self.state().filters = Some(xml);
        self
    }
    /// Never send a `<hello>`.
    pub fn with_silent_hello(self) -> Self {
        self.state().silent_hello = true;
        self
    }
    /// Send every reply as RFC 6242 chunks of at most `size` bytes, each in
    /// its own write. Chunk boundaries ignore UTF-8 and XML structure.
    pub fn with_chunk_size(self, size: usize) -> Self {
        assert!(size > 0);
        self.state().chunk_size = Some(size);
        self
    }
    /// Add a fault rule; rules are tried in the order they were added.
    pub fn with_fault(self, rule: FaultRule) -> Self {
        self.state().faults.push(rule);
        self
    }

    pub fn kinds(&self) -> Vec<RpcKind> {
        self.state().log.clone()
    }
    pub fn count(&self, matcher: &RpcMatcher) -> usize {
        self.state()
            .log
            .iter()
            .filter(|k| matcher.matches(k))
            .count()
    }
    /// `(identifier, version)` of every `<get-schema>`, in arrival order.
    pub fn schema_requests(&self) -> Vec<(String, Option<String>)> {
        self.state()
            .log
            .iter()
            .filter_map(|k| match k {
                RpcKind::GetSchema {
                    identifier,
                    version,
                } => Some((identifier.clone(), version.clone())),
                _ => None,
            })
            .collect()
    }
    pub fn sessions(&self) -> SessionStats {
        self.state().sessions
    }
    /// Forget recorded RPCs and finished sessions.
    pub fn reset_log(&self) {
        let mut state = self.state();
        state.log.clear();
        state.sessions = SessionStats {
            active: state.sessions.active,
            ..Default::default()
        };
    }
    pub async fn wait_for_sessions(&self, timeout: Duration, cond: impl Fn(&SessionStats) -> bool) {
        wait_until(timeout, || cond(&self.sessions())).await;
    }
    pub async fn wait_for_rpcs(&self, timeout: Duration, matcher: &RpcMatcher, n: usize) {
        wait_until(timeout, || self.count(matcher) >= n).await;
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: S) {
        let session_id = {
            let mut state = self.state();
            state.sessions.opened += 1;
            state.sessions.active += 1;
            state.sessions.opened as u32
        };
        // Count the end even when the serving task is aborted.
        struct EndGuard<'a>(&'a FakeDevice);
        impl Drop for EndGuard<'_> {
            fn drop(&mut self) {
                let mut state = self.0.state();
                state.sessions.active -= 1;
                state.sessions.ended += 1;
            }
        }
        let _guard = EndGuard(self);
        let _ = self.serve_inner(session_id, &mut stream).await;
    }

    async fn serve_inner<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        session_id: u32,
        stream: &mut S,
    ) -> io::Result<()> {
        let mut reader = Reader::default();
        if self.state().silent_hello {
            return reader.drain(stream).await;
        }
        let hello = format!(
            r#"<hello xmlns="{BASE_NS}"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:base:1.1</capability><capability>urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&amp;content-id=fake</capability><capability>{MONITORING_NS}?module=ietf-netconf-monitoring&amp;revision=2010-10-04</capability></capabilities><session-id>{session_id}</session-id></hello>{EOM}"#
        );
        write(stream, &hello).await?;
        if reader.eom_message(stream).await?.is_none() {
            return Ok(());
        }
        self.state().sessions.hello_completed += 1;

        while let Some(rpc) = reader.chunked_message(stream).await? {
            let Request { message_id, kind } = parse_request(&rpc);
            let fault = {
                let mut state = self.state();
                state.log.push(kind.clone());
                state
                    .faults
                    .iter_mut()
                    .find(|r| r.remaining != Some(0) && r.matcher.matches(&kind))
                    .map(|rule| {
                        if let Some(n) = rule.remaining.as_mut() {
                            *n -= 1;
                        }
                        rule.fault.clone()
                    })
            };
            let body = match fault {
                None => self.reply_body(&kind),
                Some(Fault::RpcError { tag, message }) => rpc_error(&tag, &message),
                Some(Fault::Hold(gate)) => {
                    gate.passed().await;
                    self.reply_body(&kind)
                }
                Some(Fault::Hang) => return reader.drain(stream).await,
                Some(Fault::Disconnect) => return stream.shutdown().await,
            };
            let mid = escape(&message_id);
            let reply =
                format!(r#"<rpc-reply xmlns="{BASE_NS}" message-id="{mid}">{body}</rpc-reply>"#);
            let chunk_size = self.state().chunk_size;
            match chunk_size {
                None => write(stream, &format!("\n#{}\n{reply}\n##\n", reply.len())).await?,
                Some(size) => {
                    for chunk in reply.as_bytes().chunks(size) {
                        stream
                            .write_all(format!("\n#{}\n", chunk.len()).as_bytes())
                            .await?;
                        stream.write_all(chunk).await?;
                        stream.flush().await?;
                    }
                    write(stream, "\n##\n").await?;
                }
            }
            if kind == RpcKind::CloseSession {
                return stream.shutdown().await;
            }
        }
        Ok(())
    }

    fn reply_body(&self, kind: &RpcKind) -> String {
        let state = self.state();
        match kind {
            RpcKind::GetYangLibrary => match &state.yang_library {
                Some(lib) => format!("<data>{lib}</data>"),
                None => rpc_error("operation-failed", "no YANG library"),
            },
            RpcKind::GetSchema {
                identifier,
                version,
            } => {
                let found = state
                    .schemas
                    .get(identifier)
                    .and_then(|revs| match version {
                        Some(v) => revs.get(&Some(v.clone())),
                        None => revs.get(&None).or_else(|| revs.values().next_back()),
                    });
                match found {
                    Some(text) => {
                        format!(r#"<data xmlns="{MONITORING_NS}">{}</data>"#, escape(text))
                    }
                    None => rpc_error("invalid-value", &format!("no schema {identifier}")),
                }
            }
            RpcKind::GetSubscription { id } => match id.and_then(|id| state.subscriptions.get(&id))
            {
                Some(sub) => {
                    format!(r#"<data><subscriptions xmlns="{SN_NS}">{sub}</subscriptions></data>"#)
                }
                None => "<data/>".into(),
            },
            RpcKind::GetFilters => {
                format!("<data>{}</data>", state.filters.clone().unwrap_or_default())
            }
            RpcKind::CloseSession => "<ok/>".into(),
            RpcKind::Other(op) => rpc_error("operation-not-supported", op),
        }
    }
}

fn rpc_error(tag: &str, message: &str) -> String {
    format!(
        "<rpc-error><error-type>application</error-type><error-tag>{tag}</error-tag>\
         <error-severity>error</error-severity><error-message>{}</error-message></rpc-error>",
        escape(message)
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A parsed `<rpc>`: its `message-id` and what it asks for.
struct Request {
    message_id: String,
    kind: RpcKind,
}

/// Fields of a request whose text is extracted.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Field {
    Identifier,
    Version,
    Id,
}

/// Classify a request the way a NETCONF server would: by the namespace and
/// local name of the operation and of the filter's top element, so element
/// prefixes, attribute quoting and where namespaces are declared do not
/// matter. `<get>`, `<get-config>` and `<get-data>` are treated alike, with
/// either a subtree or an xpath filter.
fn parse_request(rpc: &str) -> Request {
    use quick_xml::events::Event;
    use quick_xml::name::{Namespace, ResolveResult};

    let mut reader = quick_xml::reader::NsReader::from_str(rpc);
    let mut message_id = String::new();
    // (namespace, local name) of the open elements.
    let mut path: Vec<(String, String)> = Vec::new();
    let mut operation: Option<(String, String)> = None;
    let mut target: Option<(String, String)> = None;
    let mut xpath_select = String::new();
    let mut fields: HashMap<Field, String> = HashMap::new();
    let mut capture: Option<Field> = None;
    while let Ok((ns, event)) = reader.read_resolved_event() {
        let ns = match ns {
            ResolveResult::Bound(Namespace(ns)) => String::from_utf8_lossy(ns).into_owned(),
            _ => String::new(),
        };
        match &event {
            Event::Start(e) | Event::Empty(e) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let attr = |name: &[u8]| {
                    e.attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == name)
                        .and_then(|a| {
                            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .ok()
                                .map(|v| v.into_owned())
                        })
                };
                match path.len() {
                    0 => message_id = attr(b"message-id").unwrap_or_default(),
                    1 => operation = Some((ns.clone(), local.clone())),
                    _ => {}
                }
                if local == "filter"
                    && let Some(select) = attr(b"select")
                {
                    xpath_select = select;
                }
                if target.is_none() && path.len() >= 2 && is_get_target(&ns, &local) {
                    target = Some((ns.clone(), local.clone()));
                }
                capture = match (operation.as_ref(), ns.as_str(), local.as_str()) {
                    (Some((op_ns, op)), MONITORING_NS, "identifier")
                        if op_ns == MONITORING_NS && op == "get-schema" =>
                    {
                        Some(Field::Identifier)
                    }
                    (Some((op_ns, op)), MONITORING_NS, "version")
                        if op_ns == MONITORING_NS && op == "get-schema" =>
                    {
                        Some(Field::Version)
                    }
                    (_, SN_NS, "id")
                        if target.as_ref().is_some_and(|(_, t)| t == "subscriptions") =>
                    {
                        Some(Field::Id)
                    }
                    _ => None,
                };
                if matches!(event, Event::Start(_)) {
                    path.push((ns, local));
                } else {
                    capture = None;
                }
            }
            Event::End(_) => {
                path.pop();
                capture = None;
            }
            Event::Text(text) => {
                if let Some(field) = capture {
                    let text = text.decode().unwrap_or_default();
                    fields.entry(field).or_default().push_str(&text);
                }
            }
            Event::GeneralRef(entity) => {
                if let Some(field) = capture {
                    let entity = entity.decode().unwrap_or_default();
                    let text = match entity.as_ref() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        other => other,
                    };
                    fields.entry(field).or_default().push_str(text);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let field = |f: Field| fields.get(&f).map(|v| v.trim().to_string());
    let kind = match operation
        .as_ref()
        .map(|(ns, op)| (ns.as_str(), op.as_str()))
    {
        Some((BASE_NS, "close-session")) => RpcKind::CloseSession,
        Some((MONITORING_NS, "get-schema")) => RpcKind::GetSchema {
            identifier: field(Field::Identifier).unwrap_or_default(),
            version: field(Field::Version),
        },
        Some((BASE_NS, "get" | "get-config")) | Some((NMDA_NS, "get-data")) => {
            match target.as_ref().map(|(_, local)| local.as_str()) {
                Some("yang-library" | "modules-state") => RpcKind::GetYangLibrary,
                Some("subscriptions") => RpcKind::GetSubscription {
                    id: field(Field::Id).and_then(|id| id.parse().ok()),
                },
                Some("filters") => RpcKind::GetFilters,
                _ => classify_xpath(&xpath_select).unwrap_or_else(|| RpcKind::Other(rpc.into())),
            }
        }
        _ => RpcKind::Other(rpc.to_string()),
    };
    Request { message_id, kind }
}

/// Top elements of the data the fake device can serve.
fn is_get_target(ns: &str, local: &str) -> bool {
    matches!(
        (ns, local),
        (YANG_LIBRARY_NS, "yang-library" | "modules-state") | (SN_NS, "subscriptions" | "filters")
    )
}

/// Classify an xpath `<filter select=...>` by the local name of its first
/// step, e.g. `/sn:subscriptions/sn:subscription[sn:id='1']`.
fn classify_xpath(select: &str) -> Option<RpcKind> {
    let first_step = select.trim_start_matches('/').split(['/', '[']).next()?;
    let local = first_step.rsplit(':').next()?;
    Some(match local {
        "yang-library" | "modules-state" => RpcKind::GetYangLibrary,
        "subscriptions" => RpcKind::GetSubscription {
            id: select.split_once("id=").and_then(|(_, rest)| {
                rest.trim_start_matches(['\'', '"'])
                    .split(|c: char| !c.is_ascii_digit())
                    .next()?
                    .parse()
                    .ok()
            }),
        },
        "filters" => RpcKind::GetFilters,
        _ => return None,
    })
}

async fn write<S: AsyncWrite + Unpin>(stream: &mut S, data: &str) -> io::Result<()> {
    stream.write_all(data.as_bytes()).await?;
    stream.flush().await
}

/// RFC 6242 framing: `]]>]]>` for the hello, chunked afterwards.
#[derive(Default)]
struct Reader {
    buf: Vec<u8>,
}

impl Reader {
    /// Read more input; `false` on EOF.
    async fn fill<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> io::Result<bool> {
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    async fn drain<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> io::Result<()> {
        while self.fill(stream).await? {
            self.buf.clear();
        }
        Ok(())
    }

    async fn eom_message<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> io::Result<Option<String>> {
        loop {
            if let Some(pos) = self
                .buf
                .windows(EOM.len())
                .position(|w| w == EOM.as_bytes())
            {
                let msg = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                self.buf.drain(..pos + EOM.len());
                return Ok(Some(msg));
            }
            if !self.fill(stream).await? {
                return Ok(None);
            }
        }
    }

    async fn chunked_message<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> io::Result<Option<String>> {
        let mut msg = Vec::new();
        loop {
            // A chunk header is `\n#<len>\n`, the end of message `\n##\n`.
            if let Some(nl) = self.buf.iter().skip(1).position(|b| *b == b'\n') {
                let header = std::str::from_utf8(&self.buf[..nl + 1])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if header == "\n##" {
                    self.buf.drain(..nl + 2);
                    return Ok(Some(String::from_utf8_lossy(&msg).into_owned()));
                }
                let len: usize = header
                    .strip_prefix("\n#")
                    .and_then(|l| l.parse().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, header.to_string())
                    })?;
                if self.buf.len() >= nl + 2 + len {
                    msg.extend_from_slice(&self.buf[nl + 2..nl + 2 + len]);
                    self.buf.drain(..nl + 2 + len);
                    continue;
                }
            }
            if !self.fill(stream).await? {
                return Ok(None);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SSH server
// ---------------------------------------------------------------------------

/// Deterministic Ed25519 key derived from `seed`.
pub fn test_key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

/// Accepted user and public key.
#[derive(Debug, Clone)]
pub struct SshServerConfig {
    user: String,
    key: PublicKey,
}

impl SshServerConfig {
    pub fn with_key(user: &str, client_key: &PrivateKey) -> Self {
        Self {
            user: user.into(),
            key: client_key.public_key().clone(),
        }
    }
}

#[derive(Debug, Default)]
pub struct SshStats {
    connections: AtomicUsize,
    auth_success: AtomicUsize,
    auth_rejected: AtomicUsize,
}

impl SshStats {
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
    pub fn auth_success(&self) -> usize {
        self.auth_success.load(Ordering::SeqCst)
    }
    pub fn auth_rejected(&self) -> usize {
        self.auth_rejected.load(Ordering::SeqCst)
    }
}

/// A [`FakeDevice`] served on the `netconf` SSH subsystem. Dropping it stops
/// the listener and aborts all sessions.
pub struct SshFakeDevice {
    device: FakeDevice,
    local_addr: SocketAddr,
    stats: Arc<SshStats>,
    accept_task: JoinHandle<()>,
    sessions: Arc<Mutex<Vec<AbortHandle>>>,
}

impl SshFakeDevice {
    pub async fn spawn(
        device: FakeDevice,
        bind: SocketAddr,
        config: SshServerConfig,
    ) -> io::Result<Self> {
        Ok(Self::from_listener(
            device,
            TcpListener::bind(bind).await?,
            config,
        ))
    }

    fn from_listener(device: FakeDevice, listener: TcpListener, config: SshServerConfig) -> Self {
        let local_addr = listener.local_addr().expect("bound listener");
        let stats = Arc::new(SshStats::default());
        let sessions: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let russh_config = Arc::new(russh::server::Config {
            keys: vec![test_key(200)],
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            nodelay: true,
            ..Default::default()
        });
        let config = Arc::new(config);
        let accept_task = {
            let (device, stats, sessions) = (device.clone(), stats.clone(), sessions.clone());
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    stats.connections.fetch_add(1, Ordering::SeqCst);
                    let handler = Handler {
                        device: device.clone(),
                        config: config.clone(),
                        stats: stats.clone(),
                        channels: HashMap::new(),
                        sessions: sessions.clone(),
                    };
                    let russh_config = russh_config.clone();
                    let task = tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(russh_config, socket, handler).await
                        {
                            let _ = session.await;
                        }
                    });
                    lock(&sessions).push(task.abort_handle());
                }
            })
        };
        Self {
            device,
            local_addr,
            stats,
            accept_task,
            sessions,
        }
    }

    pub fn device(&self) -> &FakeDevice {
        &self.device
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
    pub fn stats(&self) -> &SshStats {
        &self.stats
    }
}

impl Drop for SshFakeDevice {
    fn drop(&mut self) {
        self.accept_task.abort();
        for handle in lock(&self.sessions).drain(..) {
            handle.abort();
        }
    }
}

/// Two devices on the **same port**, on `127.0.0.1` and `::1`, as the YANG
/// schema actor reaches every device on one configured port.
pub async fn spawn_fleet(
    devices: Vec<FakeDevice>,
    config: SshServerConfig,
) -> io::Result<Vec<SshFakeDevice>> {
    let Ok([a, b]) = <[FakeDevice; 2]>::try_from(devices) else {
        panic!("spawn_fleet supports exactly two devices");
    };
    for _ in 0..20 {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = first.local_addr()?.port();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
            Ok(second) => {
                return Ok(vec![
                    SshFakeDevice::from_listener(a.clone(), first, config.clone()),
                    SshFakeDevice::from_listener(b.clone(), second, config),
                ]);
            }
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::other("no port free on both 127.0.0.1 and ::1"))
}

struct Handler {
    device: FakeDevice,
    config: Arc<SshServerConfig>,
    stats: Arc<SshStats>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    sessions: Arc<Mutex<Vec<AbortHandle>>>,
}

impl Handler {
    fn accepts(&self, user: &str, key: &PublicKey) -> bool {
        user == self.config.user && key.key_data() == self.config.key.key_data()
    }
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.accepts(user, offer.public_key) {
            Ok(Auth::Accept)
        } else {
            self.stats.auth_rejected.fetch_add(1, Ordering::SeqCst);
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.accepts(user, key.public_key) {
            self.stats.auth_success.fetch_add(1, Ordering::SeqCst);
            Ok(Auth::Accept)
        } else {
            self.stats.auth_rejected.fetch_add(1, Ordering::SeqCst);
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.remove(&channel_id);
        let Some(channel) = channel.filter(|_| name == "netconf") else {
            return session.channel_failure(channel_id);
        };
        session.channel_success(channel_id)?;
        let device = self.device.clone();
        let task = tokio::spawn(async move { device.serve(channel.into_stream()).await });
        lock(&self.sessions).push(task.abort_handle());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

/// The `assets/yang/ietf-interfaces` YANG library and all its modules. The
/// asset has no `<datastore>` entries, so `running` and `operational` are
/// added as a real device would report them.
pub fn ietf_interfaces_device() -> FakeDevice {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/yang/ietf-interfaces");
    let library = std::fs::read_to_string(dir.join("yang-lib.xml")).expect("yang-lib.xml");
    let datastores: String = ["running", "operational"]
        .iter()
        .map(|ds| {
            format!(r#"<datastore><name xmlns:ds="{DS_NS}">ds:{ds}</name><schema>complete</schema></datastore>"#)
        })
        .collect();
    let device = FakeDevice::default().with_yang_library(library.replacen(
        "<content-id>",
        &format!("{datastores}<content-id>"),
        1,
    ));
    for (name, (revision, text)) in ietf_interfaces_schemas() {
        device.add_schema(&name, revision.as_deref(), text);
    }
    device
}

/// Every module of the `assets/yang/ietf-interfaces` fixture, as served by
/// [`ietf_interfaces_device`]: name -> (revision, YANG text).
pub fn ietf_interfaces_schemas() -> BTreeMap<String, (Option<String>, String)> {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/yang/ietf-interfaces/modules");
    let mut schemas = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("modules dir") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "yang") {
            let stem = path.file_stem().unwrap().to_str().unwrap();
            let (name, revision) = match stem.split_once('@') {
                Some((name, rev)) => (name, Some(rev.to_string())),
                None => (stem, None),
            };
            let text = std::fs::read_to_string(&path).unwrap();
            schemas.insert(name.to_string(), (revision, text));
        }
    }
    schemas
}

/// `(prefix, namespace)` declarations for a filter.
pub type NsDecls<'a> = &'a [(&'a str, &'a str)];

fn xmlns(decls: NsDecls<'_>) -> String {
    decls
        .iter()
        .map(|(p, ns)| format!(r#" xmlns:{p}="{ns}""#))
        .collect()
}

/// Builder for one `<subscription>` element (RFC 8639 / RFC 8641).
#[derive(Debug, Clone)]
pub struct SubscriptionXml(String);

impl SubscriptionXml {
    fn new(id: u32, target: String) -> Self {
        Self(format!("<id>{id}</id>{target}"))
    }
    fn datastore(id: u32, datastore: &str, filter: String) -> Self {
        Self::new(
            id,
            format!(
                r#"<datastore xmlns="{YP_NS}" xmlns:ds="{DS_NS}">ds:{datastore}</datastore>{filter}"#
            ),
        )
    }
    pub fn datastore_xpath(id: u32, datastore: &str, ns: NsDecls<'_>, path: &str) -> Self {
        let filter = format!(
            r#"<datastore-xpath-filter xmlns="{YP_NS}"{}>{path}</datastore-xpath-filter>"#,
            xmlns(ns)
        );
        Self::datastore(id, datastore, filter)
    }
    pub fn datastore_subtree(id: u32, datastore: &str, ns: NsDecls<'_>, subtree: &str) -> Self {
        let filter = format!(
            r#"<datastore-subtree-filter xmlns="{YP_NS}"{}>{subtree}</datastore-subtree-filter>"#,
            xmlns(ns)
        );
        Self::datastore(id, datastore, filter)
    }
    pub fn datastore_ref(id: u32, datastore: &str, filter_id: &str) -> Self {
        let filter =
            format!(r#"<selection-filter-ref xmlns="{YP_NS}">{filter_id}</selection-filter-ref>"#);
        Self::datastore(id, datastore, filter)
    }
    pub fn stream_xpath(id: u32, stream: &str, ns: NsDecls<'_>, path: &str) -> Self {
        Self::new(
            id,
            format!(
                "<stream>{stream}</stream><stream-xpath-filter{}>{path}</stream-xpath-filter>",
                xmlns(ns)
            ),
        )
    }
    pub fn stream_subtree(id: u32, stream: &str, ns: NsDecls<'_>, subtree: &str) -> Self {
        Self::new(
            id,
            format!(
                "<stream>{stream}</stream><stream-subtree-filter{}>{subtree}</stream-subtree-filter>",
                xmlns(ns)
            ),
        )
    }
    pub fn stream_ref(id: u32, stream: &str, filter_name: &str) -> Self {
        Self::new(
            id,
            format!(
                "<stream>{stream}</stream><stream-filter-name>{filter_name}</stream-filter-name>"
            ),
        )
    }
    fn push(mut self, xml: String) -> Self {
        self.0.push_str(&xml);
        self
    }
    /// `period` in centiseconds.
    pub fn periodic(self, period: u32) -> Self {
        self.push(format!(
            r#"<periodic xmlns="{YP_NS}"><period>{period}</period></periodic>"#
        ))
    }
    pub fn on_change(self, dampening_period: u32) -> Self {
        self.push(format!(
            r#"<on-change xmlns="{YP_NS}"><dampening-period>{dampening_period}</dampening-period></on-change>"#
        ))
    }
    pub fn json_encoding(self) -> Self {
        self.push(format!(
            r#"<encoding xmlns:sn="{SN_NS}">sn:encode-json</encoding>"#
        ))
    }
    pub fn xml_encoding(self) -> Self {
        self.push(format!(
            r#"<encoding xmlns:sn="{SN_NS}">sn:encode-xml</encoding>"#
        ))
    }
    /// `stop_time` as an RFC 3339 date-and-time.
    pub fn stop_time(self, stop_time: &str) -> Self {
        self.push(format!("<stop-time>{stop_time}</stop-time>"))
    }
    pub fn udp_notif(self) -> Self {
        self.push(
            r#"<transport xmlns:unt="urn:ietf:params:xml:ns:yang:ietf-udp-notif-transport">unt:udp-notif</transport>"#
                .into(),
        )
    }
    pub fn purpose(self, purpose: &str) -> Self {
        self.push(format!("<purpose>{purpose}</purpose>"))
    }
    pub fn module_version(self, name: &str, revision: Option<&str>) -> Self {
        let mut el = format!(r#"<module-version xmlns="{YPR_NS}"><name>{name}</name>"#);
        if let Some(rev) = revision {
            let _ = write!(el, "<revision>{rev}</revision>");
        }
        self.push(el + "</module-version>")
    }
    pub fn yang_library_content_id(self, content_id: &str) -> Self {
        self.push(format!(
            r#"<yang-library-content-id xmlns="{YPR_NS}">{content_id}</yang-library-content-id>"#
        ))
    }
    pub fn build(&self) -> String {
        format!("<subscription>{}</subscription>", self.0)
    }
}

/// Builder for the `<filters>` container.
#[derive(Debug, Clone, Default)]
pub struct FiltersXml(String);

impl FiltersXml {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn selection_xpath(mut self, filter_id: &str, ns: NsDecls<'_>, path: &str) -> Self {
        let _ = write!(
            self.0,
            r#"<selection-filter xmlns="{YP_NS}"><filter-id>{filter_id}</filter-id><datastore-xpath-filter{}>{path}</datastore-xpath-filter></selection-filter>"#,
            xmlns(ns)
        );
        self
    }
    pub fn stream_xpath(mut self, name: &str, ns: NsDecls<'_>, path: &str) -> Self {
        let _ = write!(
            self.0,
            "<stream-filter><name>{name}</name><stream-xpath-filter{}>{path}</stream-xpath-filter></stream-filter>",
            xmlns(ns)
        );
        self
    }
    pub fn build(&self) -> String {
        format!(r#"<filters xmlns="{SN_NS}">{}</filters>"#, self.0)
    }
}

/// The fake device must recognise requests however a protocol-correct client
/// spells them, or a client refactor would fail every test for the wrong
/// reason.
#[test]
fn fake_device_parses_protocol_equivalent_requests() {
    let cases = [
        (
            format!(
                r#"<rpc xmlns="{BASE_NS}" message-id="7"><get-schema xmlns="{MONITORING_NS}"><identifier>ietf-ip</identifier><version>2018-02-22</version><format>yang</format></get-schema></rpc>"#
            ),
            "7",
            RpcKind::GetSchema {
                identifier: "ietf-ip".into(),
                version: Some("2018-02-22".into()),
            },
        ),
        // Prefixed elements, single-quoted attribute.
        (
            format!(
                r#"<nc:rpc xmlns:nc="{BASE_NS}" message-id='8'><m:get-schema xmlns:m="{MONITORING_NS}"><m:identifier>ietf-ip</m:identifier></m:get-schema></nc:rpc>"#
            ),
            "8",
            RpcKind::GetSchema {
                identifier: "ietf-ip".into(),
                version: None,
            },
        ),
        // Subtree filter, prefixed.
        (
            format!(
                r#"<rpc xmlns="{BASE_NS}" message-id="9"><get><filter type="subtree"><sn:subscriptions xmlns:sn="{SN_NS}"><sn:subscription><sn:id>5</sn:id></sn:subscription></sn:subscriptions></filter></get></rpc>"#
            ),
            "9",
            RpcKind::GetSubscription { id: Some(5) },
        ),
        // XPath filter.
        (
            format!(
                r#"<rpc xmlns="{BASE_NS}" message-id="10"><get><filter type="xpath" xmlns:sn="{SN_NS}" select="/sn:subscriptions/sn:subscription[sn:id='6']"/></get></rpc>"#
            ),
            "10",
            RpcKind::GetSubscription { id: Some(6) },
        ),
        // NMDA <get-data>.
        (
            format!(
                r#"<rpc xmlns="{BASE_NS}" message-id="11"><get-data xmlns="{NMDA_NS}" xmlns:ds="{DS_NS}"><datastore>ds:operational</datastore><subtree-filter><yang-library xmlns="{YANG_LIBRARY_NS}"/></subtree-filter></get-data></rpc>"#
            ),
            "11",
            RpcKind::GetYangLibrary,
        ),
        (
            format!(
                r#"<rpc xmlns="{BASE_NS}" message-id="12"><get><filter><filters xmlns="{SN_NS}"/></filter></get></rpc>"#
            ),
            "12",
            RpcKind::GetFilters,
        ),
        (
            format!(r#"<x:rpc xmlns:x="{BASE_NS}" message-id="13"><x:close-session/></x:rpc>"#),
            "13",
            RpcKind::CloseSession,
        ),
    ];
    for (rpc, message_id, kind) in cases {
        let request = parse_request(&rpc);
        assert_eq!(request.message_id, message_id, "{rpc}");
        assert_eq!(request.kind, kind, "{rpc}");
    }
    let unknown = format!(r#"<rpc xmlns="{BASE_NS}" message-id="14"><edit-config/></rpc>"#);
    assert!(matches!(parse_request(&unknown).kind, RpcKind::Other(_)));
}
