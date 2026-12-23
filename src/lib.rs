//! # transport — the native P2P transport layer (subsumes iroh)
//!
//! iroh provides QUIC connections, Ed25519 identity, NAT traversal, gossip, and blob transfer.
//! The crypto primitives are already in `hashtrinity-crypto` (QUIC packet seal/open, Ed25519,
//! AES-GCM, HKDF, BLAKE3). This module provides the **transport layer** natively, cutting iroh:
//!
//! - **Phase 1**: the Transport/Connection/BiStream traits (the abstraction cut)
//! - **Phase 2**: TCP+TLS implementation (`NativeEndpoint`, tokio TcpStream + hashtrinity-rustls)
//! - **Phase 3**: native gossip protocol (`GossipBus`, epidemic broadcast on any Transport)
//! - **Phase 4**: native QUIC transport (packet/frame layer on hashtrinity-crypto's crypto)
//!
//! ## The HashTrinity face
//! - **NB/Set** = the peer set (known peers — presence, the address book)
//! - **B/Map** = the connection map (PeerId → Connection — replace on new connection)
//! - **B/U** = the stream accumulator (bytes read/written — the flow)
//! - **self** = the gossip protocol (the medium turned on itself — broadcast)

/// ACME v2 (RFC 8555) automation for [`edge::CertSource`] — the issuance worker `edge.rs`'s own
/// doc comment calls "eventually." Needs [`http_client`]'s real TLS+HTTP/1.1 client and JSON, so
/// this is behind the `native` feature too, like `http_client` — matching `native.rs`/
/// `gossip.rs`/`quic.rs`'s own `#![cfg(feature = "...")]` convention.
#[cfg(feature = "native")]
pub mod acme;
/// The certificate renewal engine: what to issue, when to renew, how to fail, how to persist.
#[cfg(feature = "native")]
pub mod acme_renew;
/// RFC 4648 and z-base32 text encoding (an Ed25519 public key as a DNS label).
pub mod base32;
pub mod bastion;
/// The CA allow-list: which CAs may issue, in what standing, and the CAA records that follow.
#[cfg(feature = "native")]
pub mod ca_policy;
/// Obtaining certificates from several CAs: choice, bounded fail-over, benching, journal, ledger.
#[cfg(feature = "native")]
pub mod ca_resilience;
/// Root-program (Mozilla CCADB, Chrome Root Store) distrust signals for the CAs we issue from.
#[cfg(feature = "native")]
pub mod ca_trust;
/// Certificate private keys: the key policy (P-256/P-384, RSA >= 3072, nothing else), the
/// generator seam, and atomic 0600 writes.
#[cfg(feature = "native")]
pub mod certkey;
#[cfg(feature = "bind-overlay")]
pub mod control;
/// Certificate Transparency monitoring: mis-issuance for our names, and SCTs in what we obtained.
#[cfg(feature = "native")]
pub mod ct_monitor;
pub mod dialkey;
/// Capability-scoped billing, telemetry, operations and notification planes.
pub mod service_planes;
pub mod discovery;
/// T5: the grant record per (agent, host, capability) - issue, resolve, rotate, revoke.
pub mod grant;
/// The DNS wire format, native — RFC 1035 messages encoded and decoded here rather than by
/// `hickory_proto` (`edge_dns`) or `simple-dns` (arriving through the `pkarr` crate). The naming
/// twin of [`native`], which did the same for `iroh::Endpoint`.
pub mod dns;
/// DNS health findings for the zones and names the edge depends on: DNSSEC chain health
/// (DS vs DNSKEY, RRSIG lifetime), RFC 8659 CAA policy, NS/SOA sanity. Pure evaluators over
/// injected lookups; the live resolver is `edge_verify`'s DNS client.
#[cfg(feature = "native")]
pub mod dns_health;
/// tas-edge — the SaaS hostname layer (managed subdomains, BYO custom hostnames). Pure
/// registry logic over hashtrinity, so it is always compiled; only the DNS halves need a dep.
pub mod edge;
pub mod edge_dns;
/// The edge data plane: hostname -> authenticated peer. Supplies the one thing
/// `native_lib::proxy` cannot express (an upstream that is a PeerId, not a host:port) and
/// reuses that module for everything else.
pub mod edge_proxy;
/// Proof-of-control checks for BYO hostnames. The sweep and its `DnsProbe` seam are always
/// compiled (and unit-tested against a static probe); only the real resolver is gated.
pub mod edge_verify;
/// Where certificate-related randomness comes from (the OS CSPRNG through aws-lc-rs), the startup
/// self-check that refuses a broken RNG, and the weak-secret gate for operator-supplied secrets.
#[cfg(feature = "native")]
pub mod entropy;
#[cfg(feature = "federation")]
pub mod federation;
pub mod gossip;
/// A minimal async HTTP client (GET/PUT + bytes), used by [`pkarr::RelayClient`] to talk to
/// pkarr relays — "native", i.e. no `pkarr` [crate] dependency. It is real TLS (`rustls`) on
/// `tokio` with `tracing` spans, so it is behind the on-by-default `native` feature: without it
/// the crate is the wire-format-only zero-dep core.
#[cfg(feature = "native")]
pub mod http_client;
/// HTTP types (`Method`, `Uri`, `HeaderMap`, `Request`/`Response`), paired with
/// [`http_client`].
pub mod http_types;
pub mod latency;
/// The load-balancing algorithm set (`RoundRobin`/`Random`/`Weighted`/`Consistent`/`Healthiest`)
/// shared between `biota-http-server`'s `kernel::Proxy` (HTTP upstreams) and this crate's own
/// `edge_proxy::ConnectorPool` (tunnelled peer connections) — extracted out of `kernel::Backends`
/// so the two proxies pick from one algorithm set, not two that could quietly drift apart.
pub mod load_balance;
pub mod mesh_dns;
pub mod native;
/// PEM / base64 plumbing for the certificate paths.
pub mod pem;
pub mod pkarr;
pub mod pkarr_relay;
/// The primitives the secure channel and signed records use: aws-lc-rs (FIPS-capable), with a
/// hashtrinity fallback for the dependency-free core.
pub mod prim;
pub mod provision;
pub mod quic;
/// Self-authenticating DNS records — an Ed25519 key signs a [`dns`] message and z-base32-encodes
/// into the label it publishes under. The native replacement for the `pkarr` crate's format half.
pub mod signed_dns;
/// The set-difference file sync and the protocol pieces under it: S3 and SigV4, HTTP/1.1 and HTTP/2,
/// gRPC and HPACK, TLS 1.3, bundles and block images. Moved here from `apeiron::map::hashtrinity::sync`.
#[cfg(feature = "syncfold")]
pub mod sync;
/// ClientHello SNI peeking for TLS passthrough routing.
pub mod tls_hello;
/// The plain/TLS stream, connection pool, and request/response wire I/O underneath
/// [`http_client`].
#[cfg(feature = "native")]
pub(crate) mod wire;
/// A small X.509 reader for the certificate lifecycle (issuer, SPKI, SANs, SCT presence,
/// fingerprints). Not a path validator.
#[cfg(feature = "native")]
pub mod x509;
/// Owner-signed object replication over the native transport (zone snapshots, ACME challenge state).
pub mod zone_sync;

use std::future::Future;
use std::io;
use std::pin::Pin;

/// A peer's identity — an Ed25519 public key (32 bytes). Same as iroh's `EndpointId`.
pub type PeerId = [u8; 32];

/// This host's outward-facing address — the source IP the kernel would use to reach the wider
/// network.
///
/// **No packet is sent.** `connect` on a UDP socket is a purely local operation: it asks the
/// kernel to pin a route and a source address, which `local_addr` then reads back. The remote
/// address only has to be routable-looking, never reachable, so this works on a host with no
/// internet access and costs one syscall pair.
///
/// This replaces the `local-ip-address` crate, which reached **14 crates exclusively** —
/// `neli` for netlink, plus `derive_builder`/`darling`/`getset`/`strsim`/`ident_case` of
/// proc-macro machinery — to answer this one question. Enumerating every interface and picking
/// among them is the harder way to ask it; the routing table already knows the answer, and this
/// is how you read it.
///
/// Prefers IPv4 and falls back to IPv6, matching what the crate it replaces returned.
///
/// # Errors
/// [`io::Error`] if neither family yields a bound socket — a host with no configured route.
pub fn local_ip() -> io::Result<std::net::IpAddr> {
    fn probe(bind: &str, peer: &str) -> io::Result<std::net::IpAddr> {
        let sock = std::net::UdpSocket::bind(bind)?;
        sock.connect(peer)?;
        Ok(sock.local_addr()?.ip())
    }
    // 198.51.100.0/24 and 2001:db8::/32 are the RFC-reserved documentation ranges: routable in
    // form, guaranteed never to belong to a real host, so nothing is contacted even by accident.
    probe("0.0.0.0:0", "198.51.100.1:80").or_else(|_| probe("[::]:0", "[2001:db8::1]:80"))
}

/// A boxed async future — the object-safe return type for trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A bi-directional byte stream — one half of a `open_bi`/`accept_bi` pair.
///
/// For TCP+TLS: one direction of a TCP connection (read OR write).
/// For QUIC: a QUIC uni-directional stream (send OR recv).
pub trait BiStream: Send {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
    fn read_exact<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<()>>;
    fn write_all<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;
    fn finish<'a>(&'a mut self) -> BoxFuture<'a, io::Result<()>>;
}

/// A connection to a peer — can open and accept bi-directional stream pairs.
///
/// A bi-directional stream pair is `(send: Box<dyn BiStream>, recv: Box<dyn BiStream>)`.
/// The `(send, recv)` pair a bi-directional stream yields.
pub type BiStreamPair = (Box<dyn BiStream>, Box<dyn BiStream>);

pub trait Connection: Send + Sync {
    /// Open a new bi-directional stream pair. Returns (send, recv).
    fn open_bi<'a>(&'a self) -> BoxFuture<'a, io::Result<BiStreamPair>>;
    /// Accept a bi-directional stream pair from the peer.
    fn accept_bi<'a>(&'a self) -> BoxFuture<'a, io::Result<BiStreamPair>>;
    /// The peer's identity (Ed25519 public key).
    fn peer_id(&self) -> PeerId;
    /// Close the connection.
    fn close<'a>(&'a self) -> BoxFuture<'a, io::Result<()>>;
}

/// A network endpoint — binds, accepts connections, connects to peers.
///
/// This is the native replacement for `iroh::Endpoint`. Both the TCP+TLS implementation
/// (`NativeEndpoint`) and the future QUIC implementation (`QuicEndpoint`) satisfy this trait.
pub trait Transport: Send + Sync {
    type Connection: Connection;

    /// This endpoint's identity (Ed25519 public key).
    fn id(&self) -> PeerId;

    /// Connect to a peer at `addr` (host:port format for TCP, or an iroh ticket for QUIC).
    fn connect<'a>(
        &'a self,
        addr: &'a str,
        alpn: &'a [u8],
    ) -> BoxFuture<'a, io::Result<Self::Connection>>;

    /// Accept one incoming connection.
    fn accept<'a>(&'a self) -> BoxFuture<'a, Option<Self::Connection>>;

    /// This endpoint's listen address.
    fn local_addr(&self) -> io::Result<String>;
}

/// Failure to connect to a specific authenticated peer.
#[derive(Debug)]
pub enum PinnedConnectError {
    /// The underlying dial or handshake failed.
    Connect(io::Error),
    /// The handshake succeeded with an identity other than the supplied peer.
    WrongPeer,
}

impl std::fmt::Display for PinnedConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => std::fmt::Display::fmt(error, f),
            Self::WrongPeer => f.write_str("connected peer differs from the pinned identity"),
        }
    }
}

impl std::error::Error for PinnedConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(error) => Some(error),
            Self::WrongPeer => None,
        }
    }
}

/// Connect and check the handshake identity before handing the connection to a
/// protocol. The address is a locator. The trusted caller supplies the expected
/// peer and remains responsible for authorizing the operation.
///
/// # Errors
/// Returns a dial/handshake error or an authenticated identity mismatch.
pub async fn connect_pinned<T: Transport + ?Sized>(
    endpoint: &T,
    address: &str,
    alpn: &[u8],
    expected_peer: &PeerId,
) -> Result<T::Connection, PinnedConnectError> {
    let connection = endpoint
        .connect(address, alpn)
        .await
        .map_err(PinnedConnectError::Connect)?;
    if connection.peer_id() != *expected_peer {
        return Err(PinnedConnectError::WrongPeer);
    }
    Ok(connection)
}

/// A serializable peer address — for out-of-band exchange (tickets, QR codes, etc.).
/// Format: `bedrock-transport://<peer_id_hex>@<host>:<port>`
#[derive(Clone, Debug, PartialEq)]
pub struct PeerAddr {
    pub peer_id: PeerId,
    pub host: String,
    pub port: u16,
}

impl PeerAddr {
    pub fn new(peer_id: PeerId, host: impl Into<String>, port: u16) -> Self {
        PeerAddr {
            peer_id,
            host: host.into(),
            port,
        }
    }

    // Kept as an inherent method: callers use it, and it is the wire form, not a `Display` impl.
    #[allow(clippy::inherent_to_string_shadow_display)]
    pub fn to_string(&self) -> String {
        format!(
            "bedrock-transport://{}@{}:{}",
            self.peer_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            self.host,
            self.port
        )
    }

    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("bedrock-transport://")?;
        let (id_hex, addr) = rest.split_once('@')?;
        let (host, port_str) = addr.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        let mut peer_id = [0u8; 32];
        if id_hex.len() != 64 {
            return None;
        }
        for i in 0..32 {
            peer_id[i] = u8::from_str_radix(&id_hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(PeerAddr {
            peer_id,
            host: host.to_string(),
            port,
        })
    }
}

impl std::fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

impl std::str::FromStr for PeerAddr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| "invalid peer address".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_addr_round_trips() {
        let id = [42u8; 32];
        let addr = PeerAddr::new(id, "10.0.0.1", 4242);
        let s = addr.to_string();
        let parsed = PeerAddr::parse(&s).unwrap();
        assert_eq!(parsed.peer_id, id);
        assert_eq!(parsed.host, "10.0.0.1");
        assert_eq!(parsed.port, 4242);
    }
}
