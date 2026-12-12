#![cfg(feature = "runtime-tokio")]
//! Native TCP transport — the iroh-free P2P endpoint.
//!
//! Replaces `iroh::Endpoint` with tokio TcpStream + a native handshake (Ed25519 static identity +
//! X25519 ephemeral Diffie-Hellman + ChaCha20-Poly1305 session encryption), all via
//! hashtrinity-crypto — not IETF TLS 1.3 wire format (the peers on this path do not need to
//! interoperate with external TLS clients, just to authenticate and encrypt with each other), but
//! the same security properties: mutual authentication, forward secrecy via fresh ephemeral keys
//! per connection, and AEAD-encrypted, tamper-evident streams.
//!
//! ## What this gives us
//! - Mutual authentication: each side proves ownership of its Ed25519 static identity by signing
//!   its ephemeral X25519 public key; the peer verifies before deriving any session key.
//! - Forward secrecy: session keys derive from a fresh X25519 ephemeral exchange every connection
//!   (`dh_agreement_is_commutative`/`_holds_for_random_scalars` in `ed25519.rs` prove the
//!   underlying DH primitive itself).
//! - Encrypted, tamper-evident streams: every frame is sealed with ChaCha20-Poly1305 under a
//!   per-direction key (so client→server and server→client never share a nonce space) and an
//!   explicit, monotonically-checked nonce counter (replay of an old frame is rejected).
//! - Ed25519 peer identity — the `PeerId` returned by `Connection::peer_id()` is the VERIFIED
//!   remote static public key, not a placeholder.
//! - Bi-directional streams (TCP gives one; we multiplex logical streams via frame headers).
//! - Zero iroh dependency.
//!
//! ## Honest scope
//! `raw_halves()` (the escape hatch for protocols that frame themselves, e.g. serving a `Router`
//! directly over the connection) returns the **plaintext** TCP halves, same as before this
//! change — encrypting that path needs a streaming AEAD adapter (no fixed-size "messages" to
//! seal), which is a further, not-yet-built slice. Only the `open_bi`/`accept_bi` framed-stream
//! path is encrypted today.
//!
//! ## What TCP gives us that QUIC doesn't need
//! - Kernel-provided congestion control (free, battle-tested — NewReno/CUBIC in the kernel)
//! - No user-space loss recovery state machine
//!
//! ## Stream multiplexing
//! TCP gives one bi-directional byte stream per connection. `open_bi`/`accept_bi` create logical
//! streams multiplexed over that one TCP connection via sealed, length-prefixed frames (see
//! `seal_frame`/`read_sealed_frame`). Each frame names its stream, and each stream has its own
//! receive buffer: a reader routes frames it encounters to the stream they name, so interleaved
//! traffic on two streams arrives per-stream in order. Ids follow QUIC's bidirectional
//! numbering (the client opens 0 mod 4, the server 1 mod 4); FIN and RESET are per stream, not
//! per connection. See `docs/design/native-stream-demux.md` for the decision record and the
//! remaining slices.

use super::{BiStream, BoxFuture, Connection, PeerId, Transport};
use crate::prim::{
    chacha20poly1305_decrypt, chacha20poly1305_encrypt, ed25519_pubkey, ed25519_sign,
    ed25519_verify, x25519_pubkey, x25519_shared,
};
use apeiron::map::hashtrinity::crypto::blake3;
use std::collections::HashMap;
use std::io;

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

/// The handshake message each side sends first: static identity + a fresh ephemeral X25519
/// public key + a signature binding the two (proves the sender holds the static secret key).
/// Wire size: 32 + 32 + 64 = 128 bytes, fixed, sent/read directly with no extra framing.
///
/// `pub(super)` — shared with `transport::quic`, which reuses this exact authentication
/// mechanism (Ed25519 static identity + X25519 ephemeral DH) over UDP instead of TCP. One
/// handshake protocol, two transports, not two independent implementations to keep in sync.
pub(super) struct HandshakeMsg {
    pub(super) static_pubkey: [u8; 32],
    pub(super) ephemeral_pubkey: [u8; 32],
    signature: [u8; 64],
}

pub(super) const HANDSHAKE_MSG_LEN: usize = 32 + 32 + 64;

impl HandshakeMsg {
    pub(super) fn build(static_secret: &[u8; 32], ephemeral_pubkey: &[u8; 32]) -> Self {
        let static_pubkey = ed25519_pubkey(static_secret);
        let signature = ed25519_sign(static_secret, ephemeral_pubkey);
        HandshakeMsg {
            static_pubkey,
            ephemeral_pubkey: *ephemeral_pubkey,
            signature,
        }
    }

    pub(super) fn to_bytes(&self) -> [u8; HANDSHAKE_MSG_LEN] {
        let mut out = [0u8; HANDSHAKE_MSG_LEN];
        out[..32].copy_from_slice(&self.static_pubkey);
        out[32..64].copy_from_slice(&self.ephemeral_pubkey);
        out[64..128].copy_from_slice(&self.signature);
        out
    }

    pub(super) fn from_bytes(buf: &[u8; HANDSHAKE_MSG_LEN]) -> io::Result<Self> {
        let mut static_pubkey = [0u8; 32];
        let mut ephemeral_pubkey = [0u8; 32];
        let mut signature = [0u8; 64];
        static_pubkey.copy_from_slice(&buf[..32]);
        ephemeral_pubkey.copy_from_slice(&buf[32..64]);
        signature.copy_from_slice(&buf[64..128]);
        let msg = HandshakeMsg {
            static_pubkey,
            ephemeral_pubkey,
            signature,
        };
        if !ed25519_verify(&msg.static_pubkey, &msg.ephemeral_pubkey, &msg.signature) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake signature verification failed",
            ));
        }
        Ok(msg)
    }
}

/// Derive the two per-direction session keys from the DH shared secret and a transcript that
/// binds both sides' static + ephemeral public keys — domain-separated per direction so
/// client→server and server→client frames never share a nonce space, and per-transcript so a
/// key can't be replayed against a different pair of peers/sessions.
pub(super) fn derive_session_keys(
    shared_secret: &[u8; 32],
    client: &HandshakeMsg,
    server: &HandshakeMsg,
) -> ([u8; 32], [u8; 32]) {
    let mut transcript = Vec::with_capacity(32 * 4 + 3);
    transcript.extend_from_slice(shared_secret);
    transcript.extend_from_slice(&client.static_pubkey);
    transcript.extend_from_slice(&client.ephemeral_pubkey);
    transcript.extend_from_slice(&server.static_pubkey);
    transcript.extend_from_slice(&server.ephemeral_pubkey);
    let mut c2s_input = transcript.clone();
    c2s_input.extend_from_slice(b"c2s");
    let mut s2c_input = transcript;
    s2c_input.extend_from_slice(b"s2c");
    (blake3(&c2s_input), blake3(&s2c_input))
}

/// Generate a fresh ephemeral X25519 keypair for one handshake. Returns (secret, public).
pub(super) fn generate_ephemeral_x25519() -> ([u8; 32], [u8; 32]) {
    let ephemeral_secret_bytes = crate::prim::random_bytes(32);
    let mut ephemeral_secret = [0u8; 32];
    ephemeral_secret.copy_from_slice(&ephemeral_secret_bytes);
    let ephemeral_pubkey = x25519_pubkey(&ephemeral_secret);
    (ephemeral_secret, ephemeral_pubkey)
}

/// Complete the DH exchange given both sides' handshake messages, resolving to *this* side's
/// (peer static identity, send key, recv key) — shared by `native` (TCP) and `quic` (UDP), the
/// only difference between them being how the two `HandshakeMsg`s reach each other on the wire.
pub(super) fn resolve_session_keys(
    ephemeral_secret: &[u8; 32],
    own_msg: &HandshakeMsg,
    peer_msg: &HandshakeMsg,
    is_client: bool,
) -> io::Result<(PeerId, [u8; 32], [u8; 32])> {
    // A low-order peer point forces an all-zero shared secret (a known contributory-behaviour
    // attack: the "session key" would be computable by anyone). Refuse the handshake.
    let shared_secret =
        x25519_shared(ephemeral_secret, &peer_msg.ephemeral_pubkey).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "peer ephemeral key is of low order",
            )
        })?;
    let (client_msg, server_msg) = if is_client {
        (own_msg, peer_msg)
    } else {
        (peer_msg, own_msg)
    };
    let (c2s_key, s2c_key) = derive_session_keys(&shared_secret, client_msg, server_msg);
    let (send_key, recv_key) = if is_client {
        (c2s_key, s2c_key)
    } else {
        (s2c_key, c2s_key)
    };
    Ok((peer_msg.static_pubkey, send_key, recv_key))
}

/// Run the handshake over a fresh TCP stream. `is_client` picks send-then-recv vs
/// recv-then-send ordering (arbitrary but must be consistent, else both sides could deadlock
/// waiting to read what the other hasn't sent yet). Returns (peer static pubkey, send key,
/// recv key) — `send_key`/`recv_key` already resolved to *this* side's direction.
async fn run_handshake(
    stream: &mut TcpStream,
    static_secret: &[u8; 32],
    is_client: bool,
) -> io::Result<(PeerId, [u8; 32], [u8; 32])> {
    let (ephemeral_secret, ephemeral_pubkey) = generate_ephemeral_x25519();
    let own_msg = HandshakeMsg::build(static_secret, &ephemeral_pubkey);
    let own_bytes = own_msg.to_bytes();

    let peer_msg = if is_client {
        stream.write_all(&own_bytes).await?;
        let mut buf = [0u8; HANDSHAKE_MSG_LEN];
        stream.read_exact(&mut buf).await?;
        HandshakeMsg::from_bytes(&buf)?
    } else {
        let mut buf = [0u8; HANDSHAKE_MSG_LEN];
        stream.read_exact(&mut buf).await?;
        let peer_msg = HandshakeMsg::from_bytes(&buf)?;
        stream.write_all(&own_bytes).await?;
        peer_msg
    };

    resolve_session_keys(&ephemeral_secret, &own_msg, &peer_msg, is_client)
}

/// Seal one frame: `[u32 stream_id][u64 len][payload]` sealed as a whole under
/// ChaCha20-Poly1305, wire-prefixed with an explicit 8-byte nonce counter and 4-byte
/// ciphertext length so the reader never has to guess.
fn seal_frame(key: &[u8; 32], counter: u64, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut plaintext = Vec::with_capacity(12 + payload.len());
    plaintext.extend_from_slice(&stream_id.to_le_bytes());
    plaintext.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    plaintext.extend_from_slice(payload);
    let nonce = nonce_from_counter(counter);
    let (ct, tag) = chacha20poly1305_encrypt(key, &nonce, &plaintext, b"bedrock-transport-native");
    let mut out = Vec::with_capacity(8 + 4 + ct.len() + 16);
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

fn nonce_from_counter(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Largest sealed-frame ciphertext accepted. Writers chunk at 4 KiB; 1 MiB leaves ample room for
/// callers that write larger buffers in one `write_all`, while bounding what an unauthenticated
/// length prefix can make the reader allocate.
const MAX_FRAME_CIPHERTEXT: usize = 1 << 20;

// ── Stream multiplexing ────────────────────────────────────────────────────────
//
// The frame plaintext is `[u32 stream word][u64 len][payload]`. The low 30 bits of the word
// are the stream id; the top two are terminal flags (FIN, RESET), so a frame's byte layout is
// unchanged and only the meaning of the high bits is new. Ids follow QUIC's bidirectional
// numbering: the client opens 0 mod 4, the server 1 mod 4, so both sides can open streams on
// one connection without colliding.

/// Bits 0..=29 of the stream word: the stream id itself.
const STREAM_ID_MASK: u32 = 0x3FFF_FFFF;
/// Bit 31: no more data will be sent on this stream (the send side is finished).
const STREAM_FIN: u32 = 1 << 31;
/// Bit 30: this stream is aborted; buffered data is discarded and reads fail.
const STREAM_RESET: u32 = 1 << 30;

/// Most concurrent streams a peer may open on one connection. A frame for a new stream past
/// it is refused (and answered with a reset), never buffered.
const MAX_CONCURRENT_STREAMS: usize = 128;
/// Per-stream receive buffer, in frames and in bytes. A stream past either cap backpressures
/// the connection's reader (lossless and bounded) rather than letting one stream grow without
/// bound.
const MAX_STREAM_BUFFERED_FRAMES: usize = 1024;
const MAX_STREAM_BUFFERED_BYTES: usize = 1 << 20;

/// Which end of the connection this is; decides the parity of the ids each side may open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamRole {
    Client,
    Server,
}

impl StreamRole {
    /// The id parity this side opens (QUIC: client 0 mod 4, server 1 mod 4).
    fn local_parity(self) -> u32 {
        match self {
            StreamRole::Client => 0,
            StreamRole::Server => 1,
        }
    }

    /// The id parity the peer opens.
    fn peer_parity(self) -> u32 {
        match self {
            StreamRole::Client => 1,
            StreamRole::Server => 0,
        }
    }
}

/// Read + open one sealed frame from `r`. Enforces strict counter monotonicity (the nonce
/// counter must be strictly greater than the last one accepted) to reject replay of an old
/// frame. Returns (stream_id, payload).
async fn read_sealed_frame(
    r: &mut OwnedReadHalf,
    key: &[u8; 32],
    last_counter: &AtomicU64,
) -> io::Result<(u32, Vec<u8>)> {
    let mut counter_buf = [0u8; 8];
    r.read_exact(&mut counter_buf).await?;
    let counter = u64::from_le_bytes(counter_buf);

    // `last_counter` starts at 0, which is never itself a valid frame counter (senders start
    // theirs at 1 — see `NativeConnection::new`'s `send_counter`), so plain `counter <= prev` is
    // enough: the first frame (counter 1) always exceeds the 0 sentinel, and no legitimate
    // counter can ever equal it afterwards.
    let prev = last_counter.load(Ordering::SeqCst);
    if counter <= prev {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "replayed or out-of-order frame counter",
        ));
    }

    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let ct_len = u32::from_le_bytes(len_buf) as usize;
    // The length is not yet authenticated: without a cap, one unauthenticated header makes us
    // allocate up to 4 GiB per connection (any Ed25519 key passes the handshake).
    if ct_len > MAX_FRAME_CIPHERTEXT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sealed frame exceeds the maximum size",
        ));
    }

    let mut ct = vec![0u8; ct_len];
    r.read_exact(&mut ct).await?;
    let mut tag = [0u8; 16];
    r.read_exact(&mut tag).await?;

    let nonce = nonce_from_counter(counter);
    let plaintext = chacha20poly1305_decrypt(key, &nonce, &ct, &tag, b"bedrock-transport-native")
        .ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "frame authentication failed")
    })?;
    last_counter.store(counter, Ordering::SeqCst);

    if plaintext.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sealed frame too short",
        ));
    }
    let stream_id = u32::from_le_bytes(plaintext[..4].try_into().unwrap());
    let payload_len = u64::from_le_bytes(plaintext[4..12].try_into().unwrap()) as usize;
    if plaintext.len() != 12 + payload_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sealed frame length mismatch",
        ));
    }
    Ok((stream_id, plaintext[12..].to_vec()))
}

/// The native endpoint — TCP listener + native handshake + Ed25519 identity.
pub struct NativeEndpoint {
    listener: Arc<TcpListener>,
    peer_id: PeerId,
    secret_key: [u8; 32],
    connections: Arc<Mutex<HashMap<PeerId, Arc<NativeConnection>>>>,
    /// Handshaken inbound connections, fed by the acceptor task `accept` starts on first use.
    incoming: Arc<tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<NativeConnection>>>>,
}

/// Longest an unauthenticated peer may take to complete the handshake. Without it a client that
/// connects and says nothing holds the handshake (and, before handshakes ran concurrently, the
/// whole accept loop) open indefinitely.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Most handshakes in flight at once; further TCP connections wait in the kernel backlog.
const MAX_INFLIGHT_HANDSHAKES: usize = 256;

impl NativeEndpoint {
    /// Bind a new endpoint on `addr` (e.g. "0.0.0.0:0" for any free port).
    /// Generates a fresh Ed25519 keypair for the endpoint identity.
    pub async fn bind(addr: &str) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let secret_key_bytes = crate::prim::random_bytes(32);
        let mut secret_key = [0u8; 32];
        secret_key.copy_from_slice(&secret_key_bytes);
        let peer_id = crate::prim::ed25519_pubkey(&secret_key);
        Ok(NativeEndpoint {
            listener: Arc::new(listener),
            peer_id,
            secret_key,
            connections: Arc::new(Mutex::new(HashMap::new())),
            incoming: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    /// Bind with a specific secret key (for identity recovery / persistence).
    pub async fn bind_with_key(addr: &str, secret_key: [u8; 32]) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let peer_id = crate::prim::ed25519_pubkey(&secret_key);
        Ok(NativeEndpoint {
            listener: Arc::new(listener),
            peer_id,
            secret_key,
            connections: Arc::new(Mutex::new(HashMap::new())),
            incoming: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    /// Bind with the identity a dialkey implies, so [`Transport::id`] — and what a peer observes
    /// in the handshake — is [`crate::dialkey::peer_id`]`(dialkey)`.
    ///
    /// The dialkey-derived secret stays inside this crate: callers that used to hand
    /// `bind_with_key` the (then secret) result of `dialkey::peer_id` use this instead.
    pub async fn bind_with_dialkey(addr: &str, dialkey: &str) -> io::Result<Self> {
        Self::bind_with_key(addr, crate::dialkey::secret_seed_do_not_expose(dialkey)).await
    }

    /// The secret key (for sealing/persistence via kleis).
    pub fn secret_key(&self) -> &[u8; 32] {
        &self.secret_key
    }
}

impl Transport for NativeEndpoint {
    type Connection = NativeConnection;

    fn id(&self) -> PeerId {
        self.peer_id
    }

    fn connect<'a>(
        &'a self,
        addr: &'a str,
        _alpn: &'a [u8],
    ) -> BoxFuture<'a, io::Result<NativeConnection>> {
        let addr = addr.to_string();
        let connections = self.connections.clone();
        let secret_key = self.secret_key;
        Box::pin(async move {
            let mut stream = TcpStream::connect(&addr).await?;
            let peer_addr = stream.peer_addr().ok();
            let (peer_id, send_key, recv_key) = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                run_handshake(&mut stream, &secret_key, true),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))??;
            let (read_half, write_half) = stream.into_split();
            let conn = NativeConnection::new(
                read_half,
                write_half,
                peer_id,
                send_key,
                recv_key,
                peer_addr.map(|a| a.to_string()),
                true, // this side dialed
            );
            let _ = connections;
            Ok(conn)
        })
    }

    /// The next authenticated inbound connection. Handshakes run concurrently, each under
    /// [`HANDSHAKE_TIMEOUT`], on an acceptor task started by the first call — so a peer that
    /// connects and stalls costs one task for ten seconds, not the listener. Failed handshakes
    /// are dropped silently; this only ever yields connections whose peer proved its identity.
    fn accept<'a>(&'a self) -> BoxFuture<'a, Option<NativeConnection>> {
        let listener = self.listener.clone();
        let secret_key = self.secret_key;
        let incoming = self.incoming.clone();
        Box::pin(async move {
            let mut slot = incoming.lock().await;
            let rx = match &mut *slot {
                Some(rx) => rx,
                None => {
                    let (tx, rx) = tokio::sync::mpsc::channel::<NativeConnection>(64);
                    tokio::spawn(async move {
                        let inflight =
                            Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_HANDSHAKES));
                        loop {
                            let permit = match inflight.clone().acquire_owned().await {
                                Ok(p) => p,
                                Err(_) => return,
                            };
                            let accepted = tokio::select! {
                                () = tx.closed() => return,
                                r = listener.accept() => r,
                            };
                            let Ok((mut stream, peer_addr)) = accepted else {
                                // EMFILE and friends: back off rather than spin.
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                continue;
                            };
                            let tx = tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let hs = tokio::time::timeout(
                                    HANDSHAKE_TIMEOUT,
                                    run_handshake(&mut stream, &secret_key, false),
                                )
                                .await;
                                let Ok(Ok((peer_id, send_key, recv_key))) = hs else {
                                    return;
                                };
                                let (read_half, write_half) = stream.into_split();
                                let conn = NativeConnection::new(
                                    read_half,
                                    write_half,
                                    peer_id,
                                    send_key,
                                    recv_key,
                                    Some(peer_addr.to_string()),
                                    false, // this side accepted
                                );
                                let _ = tx.send(conn).await;
                            });
                        }
                    });
                    slot.insert(rx)
                }
            };
            rx.recv().await
        })
    }

    fn local_addr(&self) -> io::Result<String> {
        Ok(self.listener.local_addr()?.to_string())
    }
}

/// A native TCP connection — encrypted, authenticated, provides bi-directional streams via
/// sealed frame multiplexing.
pub struct NativeConnection {
    shared: Arc<NativeShared>,
    peer_id: PeerId,
    remote_addr: Option<String>,
}

/// State shared by a connection and every stream half opened on it. Streams are demultiplexed
/// by the id in each sealed frame: one read half, one map of per-stream receive buffers.
struct NativeShared {
    read: Arc<tokio::sync::Mutex<OwnedReadHalf>>,
    write: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    /// Starts at 1 (not 0): `fetch_add(1, ..)` returns the pre-increment value, so the first
    /// frame sent uses counter 1. 0 stays reserved as `recv_last_counter`'s "nothing accepted
    /// yet" sentinel — see `read_sealed_frame`.
    send_counter: AtomicU64,
    recv_last_counter: AtomicU64,
    role: StreamRole,
    /// Next id this side opens. Ids are consumed in order and never reused.
    next_local_id: AtomicU32,
    /// The next peer id that may be opened. Each side opens ids in order (0 mod 4 for the
    /// dialer, 1 mod 4 for the accepter); a frame for a lower id belongs to a stream that was
    /// already reclaimed or refused for the cap, so it is discarded, and a frame for a higher id
    /// is refused. This keeps the map bounded without remembering every closed id.
    peer_next: AtomicU32,
    /// Live stream entries in each direction. The cap is per direction and counts only live
    /// streams, so a peer cycling through streams can never lock the other side out.
    peer_live: AtomicUsize,
    local_live: AtomicUsize,
    /// Receive state per live stream id.
    streams: tokio::sync::Mutex<HashMap<u32, Arc<StreamInbox>>>,
    /// Peer-initiated ids waiting for `accept_bi`, in arrival order.
    new_streams: tokio::sync::Mutex<std::collections::VecDeque<u32>>,
    new_stream_notify: tokio::sync::Notify,
    /// Wakes the reader task when the connection is closed.
    shutdown_notify: tokio::sync::Notify,
    counters: StreamCounters,
    /// The one frame reader has been started (see `ensure_reader_started`).
    reader_started: AtomicBool,
    closed: AtomicBool,
}

impl NativeShared {
    /// Open a local stream: allocate the next id and register its receive side.
    async fn register_local_stream(&self) -> io::Result<(u32, Arc<StreamInbox>)> {
        let mut map = self.streams.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed",
            ));
        }
        if self.local_live.load(Ordering::SeqCst) >= MAX_CONCURRENT_STREAMS {
            return Err(io::Error::other("open stream limit reached"));
        }
        // Only consume an id once the open is certain: a gap in our id sequence would make the
        // peer (which expects them in order) refuse every later stream.
        let id = self.next_local_id.fetch_add(4, Ordering::SeqCst);
        let inbox = Arc::new(StreamInbox::new());
        map.insert(id, inbox.clone());
        self.local_live.fetch_add(1, Ordering::SeqCst);
        Ok((id, inbox))
    }

    /// Deliver one opened frame to the stream it names. Called only by the connection's one
    /// reader task, so frames are routed in wire order.
    async fn route_frame(self: &Arc<Self>, word: u32, payload: Vec<u8>) {
        let id = word & STREAM_ID_MASK;
        let fin = word & STREAM_FIN != 0;
        let reset = word & STREAM_RESET != 0;

        let (inbox, is_new, refuse) = {
            let mut map = self.streams.lock().await;
            match map.get(&id).cloned() {
                Some(inbox) => (Some(inbox), false, false),
                None => {
                    let peer_parity = id % 4 == self.role.peer_parity();
                    let next = self.peer_next.load(Ordering::SeqCst);
                    let under_cap = self.peer_live.load(Ordering::SeqCst) < MAX_CONCURRENT_STREAMS;
                    if peer_parity && id < next {
                        // Stale: the stream was reclaimed. Its id is never reused.
                        (None, false, false)
                    } else if peer_parity && id == next && under_cap {
                        let inbox = Arc::new(StreamInbox::new());
                        map.insert(id, inbox.clone());
                        self.peer_next.store(id.wrapping_add(4), Ordering::SeqCst);
                        self.peer_live.fetch_add(1, Ordering::SeqCst);
                        (Some(inbox), true, false)
                    } else {
                        // An in-order id refused for the cap is consumed, not left pending: the
                        // peer allocates densely and never retries a refused id, so keeping
                        // `peer_next` here would refuse every later id as an out-of-order jump
                        // forever. A skipped id is simply unused (the refusal is local); the peer
                        // still gets the RESET below so its stream fails instead of hanging.
                        if peer_parity && id == next {
                            self.peer_next.store(id.wrapping_add(4), Ordering::SeqCst);
                        }
                        (None, false, true)
                    }
                }
            }
        };
        if is_new {
            self.new_streams.lock().await.push_back(id);
            self.new_stream_notify.notify_one();
        }
        if refuse {
            self.counters
                .rejected_frames
                .fetch_add(1, Ordering::Relaxed);
            // Tell the peer rather than let its stream hang. Sent from its own task: the
            // reader must never block on the write lock.
            let shared = self.clone();
            tokio::spawn(async move {
                let _ = shared.send_raw_frame(id | STREAM_RESET, &[]).await;
            });
            return;
        }
        let Some(inbox) = inbox else {
            self.counters.stale_frames.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Once a stream is terminal (FIN or RESET), nothing after it may reach the application:
        // a reset stream never delivers its tail, and no frame after FIN is data.
        if inbox.is_terminal() {
            self.counters
                .discarded_frames
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.counters.routed_frames.fetch_add(1, Ordering::Relaxed);
        if reset {
            inbox.mark_reset();
            self.maybe_reclaim(id).await;
            return;
        }
        if !payload.is_empty() && !inbox.push(payload).await {
            // The stream went terminal while this frame waited for buffer space.
            self.counters
                .discarded_frames
                .fetch_add(1, Ordering::Relaxed);
        }
        if fin {
            inbox.mark_fin();
            self.maybe_reclaim(id).await;
        }
    }

    /// Drop a stream's map entry once both directions are closed, freeing its slot.
    async fn maybe_reclaim(&self, id: u32) {
        let mut map = self.streams.lock().await;
        let reclaimable = map
            .get(&id)
            .map(|inbox| inbox.is_reclaimable())
            .unwrap_or(false);
        if !reclaimable || map.remove(&id).is_none() {
            return;
        }
        drop(map);
        if id % 4 == self.role.peer_parity() {
            self.peer_live.fetch_sub(1, Ordering::SeqCst);
        } else {
            self.local_live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Seal and write one frame under the connection's write half. The counter is taken under
    /// the write lock so the counter order equals the wire order (the reader rejects any
    /// counter not strictly greater than the last accepted one).
    async fn send_raw_frame(&self, word: u32, payload: &[u8]) -> io::Result<()> {
        let mut w = self.write.lock().await;
        let n = self.send_counter.fetch_add(1, Ordering::SeqCst);
        let sealed = seal_frame(&self.send_key, n, word, payload);
        w.write_all(&sealed).await
    }

    /// Start the connection's single frame reader, once, on the first framed-stream use. It
    /// owns the read half from then on: every opened frame is routed to the stream it names,
    /// which is what lets `accept_bi` see a stream before anyone has read it. Callers that take
    /// `raw_halves()` never start it (and must not mix the two paths).
    fn ensure_reader_started(self: &Arc<Self>) {
        if !self.reader_started.swap(true, Ordering::SeqCst) {
            let shared = self.clone();
            tokio::spawn(async move {
                loop {
                    if shared.closed.load(Ordering::SeqCst) {
                        return;
                    }
                    {
                        let notified = shared.shutdown_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        let mut r = shared.read.lock().await;
                        let frame = tokio::select! {
                            _ = &mut notified => return,
                            frame = read_sealed_frame(
                                &mut r,
                                &shared.recv_key,
                                &shared.recv_last_counter,
                            ) => frame,
                        };
                        drop(r);
                        match frame {
                            Ok((word, payload)) => shared.route_frame(word, payload).await,
                            Err(e) => {
                                // The connection ended under us. An orderly `close` already
                                // marked every stream finished; anything else is a failure,
                                // reported to every stream with the read's own error kind.
                                if !shared.closed.swap(true, Ordering::SeqCst) {
                                    shared.fail_all_streams(e.kind()).await;
                                }
                                shared.shutdown_notify.notify_waiters();
                                shared.new_stream_notify.notify_waiters();
                                return;
                            }
                        }
                    }
                }
            });
        }
    }

    /// The connection is gone: every stream and every pending `accept` observes it.
    async fn fail_all_streams(&self, kind: io::ErrorKind) {
        let inboxes: Vec<Arc<StreamInbox>> = {
            let map = self.streams.lock().await;
            map.values().cloned().collect()
        };
        for inbox in inboxes {
            inbox.mark_error(kind);
        }
        self.new_stream_notify.notify_waiters();
    }
}

impl NativeConnection {
    pub fn new(
        read: OwnedReadHalf,
        write: OwnedWriteHalf,
        peer_id: PeerId,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        remote_addr: Option<String>,
        is_client: bool,
    ) -> Self {
        let role = if is_client {
            StreamRole::Client
        } else {
            StreamRole::Server
        };
        NativeConnection {
            shared: Arc::new(NativeShared {
                read: Arc::new(tokio::sync::Mutex::new(read)),
                write: Arc::new(tokio::sync::Mutex::new(write)),
                send_key,
                recv_key,
                send_counter: AtomicU64::new(1),
                recv_last_counter: AtomicU64::new(0),
                role,
                next_local_id: AtomicU32::new(role.local_parity()),
                peer_next: AtomicU32::new(role.peer_parity()),
                peer_live: AtomicUsize::new(0),
                local_live: AtomicUsize::new(0),
                streams: tokio::sync::Mutex::new(HashMap::new()),
                new_streams: tokio::sync::Mutex::new(std::collections::VecDeque::new()),
                new_stream_notify: tokio::sync::Notify::new(),
                shutdown_notify: tokio::sync::Notify::new(),
                counters: StreamCounters::default(),
                reader_started: AtomicBool::new(false),
                closed: AtomicBool::new(false),
            }),
            peer_id,
            remote_addr,
        }
    }

    pub fn remote_addr(&self) -> Option<&str> {
        self.remote_addr.as_deref()
    }

    /// The raw read/write halves — for protocols that ARE the one bidirectional byte stream
    /// (HTTP, RESP) rather than the frame-multiplexed `open_bi` logical streams. Serving a
    /// `Router` over a `NativeEndpoint` accepts a connection and wraps these halves in an
    /// `AsyncRead + AsyncWrite` adapter; the transport (listener, accept, peer identity)
    /// stays this module's, only the byte-framing is the caller's.
    ///
    /// **Plaintext, deliberately** — the handshake still authenticates the connection (the
    /// caller knows `peer_id()` is a verified identity), but these bytes are NOT run through
    /// `seal_frame`/`read_sealed_frame`. Encrypting an arbitrary caller-defined byte stream needs
    /// a streaming AEAD adapter (no fixed-size messages to seal per-frame); that's a further,
    /// not-yet-built slice, not silently assumed to be covered.
    pub fn raw_halves(
        &self,
    ) -> (
        Arc<tokio::sync::Mutex<OwnedReadHalf>>,
        Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    ) {
        // Raw halves bypass the stream demux entirely; a caller taking these owns all framing.
        (self.shared.read.clone(), self.shared.write.clone())
    }
}

impl Connection for NativeConnection {
    fn open_bi<'a>(&'a self) -> BoxFuture<'a, io::Result<(Box<dyn BiStream>, Box<dyn BiStream>)>> {
        let shared = self.shared.clone();
        shared.ensure_reader_started();
        Box::pin(async move {
            let (stream_id, inbox) = shared.register_local_stream().await?;
            let send: Box<dyn BiStream> = Box::new(SealedStreamSend {
                shared: shared.clone(),
                stream_id,
                inbox: inbox.clone(),
            });
            let recv: Box<dyn BiStream> = Box::new(SealedStreamRecv {
                inbox,
                remainder: Vec::new(),
            });
            Ok((send, recv))
        })
    }

    fn accept_bi<'a>(
        &'a self,
    ) -> BoxFuture<'a, io::Result<(Box<dyn BiStream>, Box<dyn BiStream>)>> {
        let shared = self.shared.clone();
        shared.ensure_reader_started();
        Box::pin(async move {
            loop {
                let notified = shared.new_stream_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(stream_id) = shared.new_streams.lock().await.pop_front() {
                    let Some(inbox) = shared.streams.lock().await.get(&stream_id).cloned() else {
                        continue;
                    };
                    let send: Box<dyn BiStream> = Box::new(SealedStreamSend {
                        shared: shared.clone(),
                        stream_id,
                        inbox: inbox.clone(),
                    });
                    let recv: Box<dyn BiStream> = Box::new(SealedStreamRecv {
                        inbox,
                        remainder: Vec::new(),
                    });
                    return Ok((send, recv));
                }
                if shared.closed.load(Ordering::SeqCst) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed while waiting for a stream",
                    ));
                }
                notified.await;
            }
        })
    }

    fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, io::Result<()>> {
        let shared = self.shared.clone();
        Box::pin(async move {
            shared.closed.store(true, Ordering::SeqCst);
            // Wake the reader and every pending accept deterministically.
            shared.shutdown_notify.notify_waiters();
            shared.new_stream_notify.notify_waiters();
            // Wake every stream reader: no more frames will arrive.
            let inboxes: Vec<Arc<StreamInbox>> = {
                let map = shared.streams.lock().await;
                map.values().cloned().collect()
            };
            for inbox in inboxes {
                inbox.mark_fin();
            }
            let write = shared.write.clone();
            let mut w = write.lock().await;
            w.shutdown().await
        })
    }
}

/// The send half of a sealed bi-directional stream.
struct SealedStreamSend {
    shared: Arc<NativeShared>,
    stream_id: u32,
    inbox: Arc<StreamInbox>,
}

impl BiStream for SealedStreamSend {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot read from send stream",
            ))
        })
    }

    fn read_exact<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot read from send stream",
            ))
        })
    }

    fn write_all<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        let data = data.to_vec();
        let shared = self.shared.clone();
        let stream_id = self.stream_id;
        Box::pin(async move {
            if data.is_empty() {
                // An empty payload would be indistinguishable from EOF on the receive side.
                return Ok(());
            }
            shared.send_raw_frame(stream_id, &data).await
        })
    }

    fn finish<'a>(&'a mut self) -> BoxFuture<'a, io::Result<()>> {
        let shared = self.shared.clone();
        let inbox = self.inbox.clone();
        let stream_id = self.stream_id;
        Box::pin(async move {
            // FIN closes THIS stream's send direction only; the connection (and every other
            // stream) stays open. `Connection::close` is the connection-wide shutdown.
            shared.send_raw_frame(stream_id | STREAM_FIN, &[]).await?;
            inbox.mark_send_finished();
            shared.maybe_reclaim(stream_id).await;
            Ok(())
        })
    }
}

/// The recv half of a sealed bi-directional stream.
struct SealedStreamRecv {
    inbox: Arc<StreamInbox>,
    /// The tail of a payload that did not fit the caller's buffer, kept for the next read
    /// instead of being dropped.
    remainder: Vec<u8>,
}

impl SealedStreamRecv {
    /// Read the next payload for this stream from its own buffer, waiting for the reader task
    /// to route more. RESET is an error, FIN is EOF.
    async fn next_payload(&self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.inbox.is_reset() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "stream reset by peer",
                ));
            }
            if let Some(payload) = self.inbox.try_pop() {
                return Ok(Some(payload));
            }
            if self.inbox.is_fin() {
                return Ok(None);
            }
            if let Some(kind) = self.inbox.terminal_error() {
                return Err(io::Error::new(kind, "connection closed"));
            }
            let notified = self.inbox.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // Re-check after registering: a frame routed in between must not be missed.
            if self.inbox.is_reset() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "stream reset by peer",
                ));
            }
            if let Some(payload) = self.inbox.try_pop() {
                return Ok(Some(payload));
            }
            if self.inbox.is_fin() {
                return Ok(None);
            }
            notified.await;
        }
    }
}

impl BiStream for SealedStreamRecv {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.remainder.is_empty() {
                match self.next_payload().await? {
                    Some(payload) => self.remainder = payload,
                    None => return Ok(0),
                }
            }
            let n = self.remainder.len().min(buf.len());
            buf[..n].copy_from_slice(&self.remainder[..n]);
            self.remainder.drain(..n);
            Ok(n)
        })
    }

    fn read_exact<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut filled = 0;
            while filled < buf.len() {
                let n = self.read(&mut buf[filled..]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream finished before the buffer was filled",
                    ));
                }
                filled += n;
            }
            Ok(())
        })
    }

    fn write_all<'a>(&'a mut self, _data: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot write to recv stream",
            ))
        })
    }

    fn finish<'a>(&'a mut self) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// One stream's receive buffer: ordered payloads, its terminal state, and the buffer bound that
/// backpressures the connection's reader (never a silent drop).
struct StreamInbox {
    queue: Mutex<std::collections::VecDeque<Vec<u8>>>,
    buffered_bytes: AtomicUsize,
    fin: AtomicBool,
    reset: AtomicBool,
    /// This side has sent its FIN; with a terminal receive side the stream can be reclaimed.
    send_finished: AtomicBool,
    /// Why the connection ended, when it did: reads return it after buffered data.
    error: Mutex<Option<io::ErrorKind>>,
    data_notify: tokio::sync::Notify,
    /// Wakes the reader task when the application drains a full buffer.
    space_notify: tokio::sync::Notify,
}

impl StreamInbox {
    fn new() -> Self {
        StreamInbox {
            queue: Mutex::new(std::collections::VecDeque::new()),
            buffered_bytes: AtomicUsize::new(0),
            fin: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            send_finished: AtomicBool::new(false),
            error: Mutex::new(None),
            data_notify: tokio::sync::Notify::new(),
            space_notify: tokio::sync::Notify::new(),
        }
    }

    /// Buffer one payload, waiting for the application to drain when full (backpressure - the
    /// frame is never dropped). `false` when the stream went terminal while waiting.
    async fn push(&self, payload: Vec<u8>) -> bool {
        loop {
            if self.is_terminal() {
                return false;
            }
            {
                let mut queue = self.queue.lock().unwrap();
                let bytes = self.buffered_bytes.load(Ordering::Relaxed);
                if queue.len() < MAX_STREAM_BUFFERED_FRAMES
                    && bytes + payload.len() <= MAX_STREAM_BUFFERED_BYTES
                {
                    self.buffered_bytes
                        .fetch_add(payload.len(), Ordering::Relaxed);
                    queue.push_back(payload);
                    drop(queue);
                    self.data_notify.notify_one();
                    return true;
                }
            }
            let notified = self.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // Re-check after registering: a pop in between must not be missed.
            let has_room = {
                let queue = self.queue.lock().unwrap();
                queue.len() < MAX_STREAM_BUFFERED_FRAMES
                    && self.buffered_bytes.load(Ordering::Relaxed) + payload.len()
                        <= MAX_STREAM_BUFFERED_BYTES
            };
            if !has_room {
                notified.await;
            }
        }
    }

    fn try_pop(&self) -> Option<Vec<u8>> {
        let mut queue = self.queue.lock().unwrap();
        let payload = queue.pop_front()?;
        self.buffered_bytes
            .fetch_sub(payload.len(), Ordering::Relaxed);
        drop(queue);
        self.space_notify.notify_one();
        Some(payload)
    }

    fn mark_fin(&self) {
        self.fin.store(true, Ordering::SeqCst);
        self.data_notify.notify_one();
        self.space_notify.notify_one();
    }

    fn mark_reset(&self) {
        self.reset.store(true, Ordering::SeqCst);
        let mut queue = self.queue.lock().unwrap();
        queue.clear();
        self.buffered_bytes.store(0, Ordering::SeqCst);
        drop(queue);
        self.data_notify.notify_one();
        self.space_notify.notify_one();
    }

    fn mark_send_finished(&self) {
        self.send_finished.store(true, Ordering::SeqCst);
    }

    fn is_fin(&self) -> bool {
        self.fin.load(Ordering::SeqCst)
    }

    fn is_reset(&self) -> bool {
        self.reset.load(Ordering::SeqCst)
    }

    /// The receive direction can deliver nothing more.
    fn is_terminal(&self) -> bool {
        self.is_fin() || self.is_reset()
    }

    /// Both directions are closed: the map entry can go.
    fn is_reclaimable(&self) -> bool {
        self.is_terminal() && self.send_finished.load(Ordering::SeqCst)
    }

    /// The connection ended abnormally: remember the error kind and wake readers.
    fn mark_error(&self, kind: io::ErrorKind) {
        *self.error.lock().unwrap() = Some(kind);
        self.data_notify.notify_one();
        self.space_notify.notify_one();
    }

    fn terminal_error(&self) -> Option<io::ErrorKind> {
        *self.error.lock().unwrap()
    }
}

/// Per-connection counters for the stream demux (tests and diagnostics; no behaviour reads them).
#[derive(Default)]
struct StreamCounters {
    routed_frames: AtomicU64,
    rejected_frames: AtomicU64,
    stale_frames: AtomicU64,
    discarded_frames: AtomicU64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn endpoint_binds_and_accepts() {
        let endpoint = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = endpoint.local_addr().unwrap();
        // The endpoint is bound and listening
        assert!(addr.contains("127.0.0.1"));
    }

    /// Concurrent writers on one connection must not trip the receiver's replay check, and each
    /// stream must deliver its own frames in send order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_writers_never_produce_out_of_order_counters() {
        // Needs real parallelism: on a single-threaded runtime nothing can run between taking a
        // counter and queueing for the write lock, so the (fixed) race could never fire.
        const WRITERS: usize = 8;
        const PER_WRITER: usize = 1500;
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let reader = tokio::spawn(async move {
            let conn = std::sync::Arc::new(Transport::accept(&server).await.unwrap());
            let mut readers = Vec::new();
            for _ in 0..WRITERS {
                let conn = conn.clone();
                readers.push(tokio::spawn(async move {
                    let (_, mut recv) = Connection::accept_bi(&*conn).await.unwrap();
                    let mut buf = [0u8; 16];
                    for expected in 0..PER_WRITER {
                        recv.read_exact(&mut buf)
                            .await
                            .expect("no frame may be rejected as a replay");
                        assert_eq!(
                            u64::from_le_bytes(buf[8..].try_into().unwrap()),
                            expected as u64,
                            "one stream's frames must arrive in send order"
                        );
                    }
                }));
            }
            for r in readers {
                r.await.unwrap();
            }
            WRITERS * PER_WRITER
        });
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = std::sync::Arc::new(Transport::connect(&client, &addr, b"test").await.unwrap());
        let mut tasks = Vec::new();
        for w in 0..WRITERS {
            let conn = conn.clone();
            tasks.push(tokio::spawn(async move {
                let (mut send, _) = Connection::open_bi(&*conn).await.unwrap();
                for i in 0..PER_WRITER {
                    let mut frame = [0u8; 16];
                    frame[..8].copy_from_slice(&(w as u64).to_le_bytes());
                    frame[8..].copy_from_slice(&(i as u64).to_le_bytes());
                    send.write_all(&frame).await.unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(20), reader)
                .await
                .unwrap()
                .unwrap(),
            WRITERS * PER_WRITER
        );
    }

    /// Interleaved writes on two stream ids must arrive per-stream, in each stream's own order.
    /// RED before the demux (both halves shared one queue, so a reader got the other stream's
    /// frames), GREEN after.
    #[tokio::test]
    async fn interleaved_writes_on_two_streams_arrive_per_stream_in_order() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            let mut streams = Vec::new();
            for _ in 0..2 {
                let (_, recv) = Connection::accept_bi(&conn).await.unwrap();
                streams.push(recv);
            }
            // Read the streams one after the other: on a shared queue the first read would
            // consume the other stream's frame (a deterministic RED before the demux).
            for mut recv in streams {
                let mut buf = [0u8; 8];
                let n = recv.read(&mut buf).await.unwrap();
                assert_eq!(n, 2);
                assert_eq!(buf[1], b'1', "the first frame of a stream is its 1");
                let tag = buf[0];
                let n = recv.read(&mut buf).await.unwrap();
                assert_eq!(n, 2);
                assert_eq!(
                    &buf[..2],
                    &[tag, b'2'],
                    "a stream never sees the other's frame"
                );
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Transport::connect(&client, &addr, b"t").await.unwrap();
        let (mut a, _) = Connection::open_bi(&conn).await.unwrap();
        let (mut b, _) = Connection::open_bi(&conn).await.unwrap();
        a.write_all(b"a1").await.unwrap();
        b.write_all(b"b1").await.unwrap();
        a.write_all(b"a2").await.unwrap();
        b.write_all(b"b2").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), server_task)
            .await
            .expect("both streams must complete")
            .unwrap();
    }

    /// FIN is per stream: finishing one stream reads as EOF there, while the other stream stays
    /// open and readable until it is finished too. RED before the demux (`finish` shut the whole
    /// connection's write half), GREEN after.
    #[tokio::test]
    async fn fin_on_one_stream_does_not_finish_the_connection() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = std::sync::Arc::new(Transport::accept(&server).await.unwrap());
            let mut readers = Vec::new();
            for _ in 0..2 {
                let conn = conn.clone();
                readers.push(tokio::spawn(async move {
                    let (_, mut recv) = Connection::accept_bi(&*conn).await.unwrap();
                    let mut buf = [0u8; 8];
                    let n = recv.read(&mut buf).await.unwrap();
                    assert_eq!(n, 1);
                    let tag = buf[0];
                    if tag == b'a' {
                        // The peer finished this stream: EOF here, and only here.
                        assert_eq!(
                            recv.read(&mut buf).await.unwrap(),
                            0,
                            "FIN must read as EOF"
                        );
                    } else {
                        // The peer has NOT finished this stream: no EOF and no error yet.
                        let pending = tokio::time::timeout(
                            std::time::Duration::from_millis(150),
                            recv.read(&mut buf),
                        )
                        .await;
                        assert!(
                            pending.is_err(),
                            "FIN on the other stream must not end this one"
                        );
                        assert_eq!(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                recv.read(&mut buf)
                            )
                            .await
                            .unwrap()
                            .unwrap(),
                            0
                        );
                    }
                }));
            }
            for r in readers {
                r.await.unwrap();
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Transport::connect(&client, &addr, b"t").await.unwrap();
        let (mut a, _) = Connection::open_bi(&conn).await.unwrap();
        let (mut b, _) = Connection::open_bi(&conn).await.unwrap();
        a.write_all(b"a").await.unwrap();
        a.finish().await.unwrap();
        b.write_all(b"b").await.unwrap();
        // Give the server time to observe that B is still open, then finish it.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        b.finish().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), server_task)
            .await
            .expect("both streams must complete")
            .unwrap();
    }

    /// A RESET stream is terminal: frames after it are discarded, never delivered around the
    /// gap the reset left. (Round 1 review G1.)
    #[tokio::test]
    async fn a_reset_stream_never_delivers_later_frames() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            let (_, mut recv) = Connection::accept_bi(&conn).await.unwrap();
            let mut seen: Vec<Vec<u8>> = Vec::new();
            let mut buf = [0u8; 16];
            loop {
                match recv.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => seen.push(buf[..n].to_vec()),
                    Err(e) => {
                        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                        break;
                    }
                }
            }
            assert!(
                !seen.iter().any(|s| s.as_slice() == b"after"),
                "a post-reset frame was delivered: {seen:?}"
            );
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Transport::connect(&client, &addr, b"t").await.unwrap();
        let (mut send, _) = Connection::open_bi(&conn).await.unwrap();
        send.write_all(b"before").await.unwrap();
        let id = conn.shared.next_local_id.load(Ordering::SeqCst) - 4;
        conn.shared
            .send_raw_frame(id | STREAM_RESET, &[])
            .await
            .unwrap();
        conn.shared.send_raw_frame(id, b"after").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("server must observe the reset")
            .unwrap();
    }

    /// `close()` must wake a pending `accept_bi` deterministically. (Round 1 review G2.)
    #[tokio::test]
    async fn close_wakes_a_pending_accept() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move { Transport::accept(&server).await.unwrap() });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Arc::new(Transport::connect(&client, &addr, b"t").await.unwrap());
        let accepting = {
            let conn = conn.clone();
            tokio::spawn(async move { Connection::accept_bi(&*conn).await })
        };
        // Let accept_bi actually park before closing.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        conn.close().await.unwrap();

        let result = tokio::time::timeout(std::time::Duration::from_secs(2), accepting)
            .await
            .expect("accept_bi must not hang after close()")
            .unwrap();
        assert!(
            result.is_err(),
            "accept after close must fail, not yield a stream"
        );
        let _server_conn = server_task.await.unwrap();
    }

    /// Stream state is reclaimed once both directions close, so the 128 cap counts LIVE streams:
    /// 200 sequential streams on one connection all succeed. (Round 1 review G3.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streams_are_reclaimed_and_the_cap_counts_live_streams() {
        const ROUNDS: usize = 200;
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            for _ in 0..ROUNDS {
                let (mut send, mut recv) = Connection::accept_bi(&conn).await.unwrap();
                let mut buf = [0u8; 4];
                recv.read_exact(&mut buf).await.unwrap();
                send.write_all(&buf).await.unwrap();
                send.finish().await.unwrap();
                // Drain the peer's FIN so this stream reaches its terminal state.
                assert_eq!(recv.read(&mut buf).await.unwrap(), 0);
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(conn.shared.streams.lock().await.len() < 8);
            assert!(conn.shared.peer_live.load(Ordering::SeqCst) < 8);
            conn
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Transport::connect(&client, &addr, b"t").await.unwrap();
        for i in 0..ROUNDS {
            let (mut send, mut recv) = Connection::open_bi(&conn).await.unwrap();
            send.write_all(&(i as u32).to_le_bytes()).await.unwrap();
            send.finish().await.unwrap();
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, (i as u32).to_le_bytes());
            assert_eq!(recv.read(&mut buf).await.unwrap(), 0); // the server's FIN
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(conn.shared.streams.lock().await.len() < 8);
        assert!(conn.shared.local_live.load(Ordering::SeqCst) < 8);
        tokio::time::timeout(std::time::Duration::from_secs(10), server_task)
            .await
            .expect("server side must finish")
            .unwrap();
    }

    /// Poll an atomic condition until it holds: the reader task routes frames asynchronously.
    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..500 {
            if cond() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("condition never held");
    }

    /// The application closed both directions of one stream: the map entry is reclaimed.
    async fn reclaim(shared: &NativeShared, id: u32) {
        let inbox = shared
            .streams
            .lock()
            .await
            .get(&id)
            .cloned()
            .expect("the stream is live");
        inbox.mark_fin();
        inbox.mark_send_finished();
        shared.maybe_reclaim(id).await;
    }

    /// Open one client/server connection pair, with the server's frame reader started.
    async fn connected_pair() -> (NativeConnection, NativeConnection) {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let (server_conn, client_conn) =
            tokio::join!(async { Transport::accept(&server).await.unwrap() }, async {
                Transport::connect(&client, &addr, b"t").await.unwrap()
            },);
        server_conn.shared.ensure_reader_started();
        (server_conn, client_conn)
    }

    /// A cap refusal must consume the refused id: the peer allocates densely, so leaving
    /// `peer_next` on it makes every later id a jump-refusal - a permanent wedge after one cap
    /// event. (Round-2 review, fix forward.)
    #[tokio::test]
    async fn a_refused_stream_id_does_not_wedge_the_peer_sequence() {
        let (server_conn, client_conn) = connected_pair().await;
        let shared = &server_conn.shared;
        // Fill the peer direction to its cap with client-opened ids (0 mod 4).
        for i in 0..MAX_CONCURRENT_STREAMS as u32 {
            client_conn
                .shared
                .send_raw_frame(i * 4, b"x")
                .await
                .unwrap();
        }
        wait_until(|| shared.peer_live.load(Ordering::SeqCst) == MAX_CONCURRENT_STREAMS).await;
        // The 129th is refused for the cap ...
        client_conn.shared.send_raw_frame(512, b"y").await.unwrap();
        wait_until(|| shared.counters.rejected_frames.load(Ordering::Relaxed) == 1).await;
        // ... and it is skipped, so the peer's next id is not an out-of-order jump.
        assert_eq!(
            shared.peer_next.load(Ordering::SeqCst),
            516,
            "a cap refusal must advance the expected peer id"
        );
        // Room again: the peer's next id is accepted.
        reclaim(shared, 0).await;
        assert_eq!(shared.peer_live.load(Ordering::SeqCst), 127);
        client_conn.shared.send_raw_frame(516, b"z").await.unwrap();
        wait_until(|| shared.peer_live.load(Ordering::SeqCst) == MAX_CONCURRENT_STREAMS).await;
        assert!(shared.streams.lock().await.contains_key(&516));
    }

    /// Repeated refusals each advance the expected id; they never pile up into a wedge.
    #[tokio::test]
    async fn repeated_cap_refusals_do_not_accumulate() {
        let (server_conn, client_conn) = connected_pair().await;
        let shared = &server_conn.shared;
        for i in 0..MAX_CONCURRENT_STREAMS as u32 {
            client_conn
                .shared
                .send_raw_frame(i * 4, b"x")
                .await
                .unwrap();
        }
        wait_until(|| shared.peer_live.load(Ordering::SeqCst) == MAX_CONCURRENT_STREAMS).await;
        for id in [512u32, 516, 520, 524] {
            client_conn.shared.send_raw_frame(id, b"x").await.unwrap();
        }
        wait_until(|| shared.counters.rejected_frames.load(Ordering::Relaxed) == 4).await;
        assert_eq!(shared.peer_next.load(Ordering::SeqCst), 528);
        reclaim(shared, 0).await;
        client_conn.shared.send_raw_frame(528, b"z").await.unwrap();
        wait_until(|| shared.peer_live.load(Ordering::SeqCst) == MAX_CONCURRENT_STREAMS).await;
        assert!(shared.streams.lock().await.contains_key(&528));
    }

    /// A dense allocator that overshoots the cap is refused, not wedged: the extras are skipped,
    /// the live count stays bounded, and the connection keeps accepting as streams close.
    #[tokio::test]
    async fn dense_allocation_past_the_cap_stays_usable() {
        const TOTAL: u32 = 136;
        const EXTRA: u32 = TOTAL - MAX_CONCURRENT_STREAMS as u32;
        let (server_conn, client_conn) = connected_pair().await;
        let shared = &server_conn.shared;
        for i in 0..TOTAL {
            client_conn
                .shared
                .send_raw_frame(i * 4, b"x")
                .await
                .unwrap();
        }
        wait_until(|| shared.counters.rejected_frames.load(Ordering::Relaxed) == EXTRA as u64)
            .await;
        assert_eq!(
            shared.peer_live.load(Ordering::SeqCst),
            MAX_CONCURRENT_STREAMS
        );
        assert_eq!(shared.peer_next.load(Ordering::SeqCst), TOTAL * 4);
        // Close the extra many streams: the peer's next ids are accepted again.
        for id in 0..EXTRA {
            reclaim(shared, id * 4).await;
        }
        assert_eq!(
            shared.peer_live.load(Ordering::SeqCst),
            MAX_CONCURRENT_STREAMS - EXTRA as usize
        );
        for i in TOTAL..TOTAL + EXTRA {
            client_conn
                .shared
                .send_raw_frame(i * 4, b"y")
                .await
                .unwrap();
        }
        wait_until(|| shared.peer_live.load(Ordering::SeqCst) == MAX_CONCURRENT_STREAMS).await;
        assert!(shared.peer_live.load(Ordering::SeqCst) <= MAX_CONCURRENT_STREAMS);
    }

    /// Documented treatment of a frame for an id the sender may not open: it is refused and
    /// counted, and it never creates a stream. (The peer's parity is fixed by its role: a client
    /// opens 0 mod 4, so id 1 from a client is refused by the server.)
    #[tokio::test]
    async fn a_frame_for_a_wrong_parity_id_is_refused() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            // No framed read is issued here, so start the frame reader explicitly: it is what
            // routes (and refuses) incoming frames.
            conn.shared.ensure_reader_started();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert_eq!(
                conn.shared.counters.rejected_frames.load(Ordering::Relaxed),
                1
            );
            assert!(conn.shared.new_streams.lock().await.is_empty());
            assert!(conn.shared.streams.lock().await.get(&1).is_none());
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Transport::connect(&client, &addr, b"t").await.unwrap();
        // Id 1 is the server's to open, not the client's.
        conn.shared.send_raw_frame(1, b"rogue").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("server must observe the refused frame")
            .unwrap();
    }

    /// An unauthenticated length prefix must not make the reader allocate gigabytes.
    #[tokio::test]
    async fn an_oversized_length_prefix_is_refused_before_allocating() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attacker = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut header = 1u64.to_le_bytes().to_vec(); // a plausible counter
            header.extend_from_slice(&u32::MAX.to_le_bytes()); // 4 GiB "ciphertext"
            s.write_all(&header).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let (stream, _) = listener.accept().await.unwrap();
        let (mut r, _w) = stream.into_split();
        let last = AtomicU64::new(0);
        let err = read_sealed_frame(&mut r, &[1u8; 32], &last)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("maximum size"), "{err}");
        attacker.abort();
    }

    /// A peer that connects and never speaks must not stop the next, honest peer from being
    /// accepted: handshakes are concurrent and each is bounded.
    #[tokio::test]
    async fn a_stalled_handshake_does_not_block_the_next_connection() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = Transport::id(&server);

        let _squatters: Vec<_> = {
            let mut v = Vec::new();
            for _ in 0..3 {
                v.push(tokio::net::TcpStream::connect(&addr).await.unwrap());
            }
            v
        };
        let accepter = tokio::spawn(async move {
            Transport::accept(&server)
                .await
                .map(|c| Connection::peer_id(&c))
        });

        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let client_id = Transport::id(&client);
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Transport::connect(&client, &addr, b"t"),
        )
        .await
        .expect("honest handshake must not wait behind stalled ones")
        .unwrap();
        assert_eq!(Connection::peer_id(&conn), server_id);
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), accepter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(seen, Some(client_id));
    }

    #[tokio::test]
    async fn connect_and_send_frame() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await;
            assert!(conn.is_some());
            let conn = conn.unwrap();
            let (_, mut recv) = Connection::accept_bi(&conn).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = recv.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello native transport");
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let conn = Transport::connect(&client, &addr, b"test").await.unwrap();
        let (mut send, _) = Connection::open_bi(&conn).await.unwrap();
        send.write_all(b"hello native transport").await.unwrap();
        send.finish().await.ok();

        server_task.await.unwrap();
    }

    /// The handshake authenticates each side by its Ed25519 static identity — `peer_id()` on
    /// both ends must be the OTHER side's real identity, not a placeholder, and each side's
    /// bound identity (`Transport::id()`) must match what the other observes.
    #[tokio::test]
    async fn peer_id_is_the_verified_remote_static_identity() {
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = Transport::id(&server);

        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            Connection::peer_id(&conn)
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let client_id = Transport::id(&client);
        let conn = Transport::connect(&client, &addr, b"test").await.unwrap();
        let observed_server_id = Connection::peer_id(&conn);
        assert_eq!(observed_server_id, server_id);

        let observed_client_id = server_task.await.unwrap();
        assert_eq!(observed_client_id, client_id);
    }

    /// `dialkey::peer_id` must be the identity a dialkey-bound endpoint really presents on the
    /// wire — in both directions — and must not be the secret the handshake keys are derived from.
    /// Before the fix `peer_id` returned the seed, so the observed id (the public key of that seed)
    /// never equalled it and a peer pinned by `peer_id(dialkey)` could never authenticate.
    #[tokio::test]
    async fn a_dialkey_bound_endpoint_presents_dialkey_peer_id_on_the_wire() {
        let dialkey = "g17-test-dialkey";
        let expected = crate::dialkey::peer_id(dialkey);
        assert_ne!(expected, crate::dialkey::secret_seed_do_not_expose(dialkey));

        // Rolling-upgrade compatibility: a 0.1.x caller bound with `bind_with_key(peer_id_0_1(k))`,
        // i.e. with the seed as the secret. Its wire identity is the one `bind_with_dialkey` now gives.
        let legacy = NativeEndpoint::bind_with_key(
            "127.0.0.1:0",
            crate::dialkey::secret_seed_do_not_expose(dialkey),
        )
        .await
        .unwrap();
        assert_eq!(
            Transport::id(&legacy),
            expected,
            "migrating must not change the wire identity"
        );

        // dialkey-bound server, anonymous client.
        let server = NativeEndpoint::bind_with_dialkey("127.0.0.1:0", dialkey)
            .await
            .unwrap();
        assert_eq!(Transport::id(&server), expected);
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            Connection::peer_id(&conn)
        });
        let client = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let client_id = Transport::id(&client);
        let conn = Transport::connect(&client, &addr, b"test").await.unwrap();
        assert_eq!(
            Connection::peer_id(&conn),
            expected,
            "client observes the server's dialkey peer_id"
        );
        assert_eq!(server_task.await.unwrap(), client_id);

        // anonymous server, dialkey-bound client.
        let server = NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = Transport::accept(&server).await.unwrap();
            Connection::peer_id(&conn)
        });
        let client = NativeEndpoint::bind_with_dialkey("127.0.0.1:0", dialkey)
            .await
            .unwrap();
        let _conn = Transport::connect(&client, &addr, b"test").await.unwrap();
        assert_eq!(
            server_task.await.unwrap(),
            expected,
            "server observes the client's dialkey peer_id"
        );
    }

    /// The data actually on the wire must not contain the plaintext — proves the frame is
    /// genuinely sealed, not just logically encrypted in a way that happens to still work.
    #[tokio::test]
    async fn wire_bytes_do_not_contain_plaintext() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret_a = {
            let b = crate::prim::random_bytes(32);
            let mut s = [0u8; 32];
            s.copy_from_slice(&b);
            s
        };
        let secret_b = {
            let b = crate::prim::random_bytes(32);
            let mut s = [0u8; 32];
            s.copy_from_slice(&b);
            s
        };

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (_, send_key, recv_key) =
                run_handshake(&mut stream, &secret_b, false).await.unwrap();
            (stream, send_key, recv_key)
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut client_stream = TcpStream::connect(addr).await.unwrap();
        let (_, client_send_key, _client_recv_key) =
            run_handshake(&mut client_stream, &secret_a, true)
                .await
                .unwrap();

        let secret_payload = b"the quick brown fox jumps over the lazy dog - top secret";
        let sealed = seal_frame(&client_send_key, 0, 0, secret_payload);
        // The plaintext payload must not appear anywhere in the sealed bytes.
        assert!(!contains_subslice(&sealed, secret_payload));

        let _ = server_task.await.unwrap();
        let _ = client_stream.shutdown().await;
    }

    /// A replayed / out-of-order frame counter must be rejected, not silently accepted. Exercises
    /// `read_sealed_frame` directly over a real TCP loopback pair: seal counter 5 and counter 3
    /// (out of order) back-to-back on the wire, confirm the first opens and the second — whose
    /// counter doesn't exceed the last accepted one — is rejected.
    #[tokio::test]
    async fn replayed_frame_counter_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client_stream = TcpStream::connect(addr).await.unwrap();
        let server_stream = accept_task.await.unwrap();
        let (mut server_read, _server_write) = server_stream.into_split();
        let (_client_read, mut client_write) = client_stream.into_split();

        let key = [7u8; 32];
        let last_counter = AtomicU64::new(0);

        let sealed_5 = seal_frame(&key, 5, 0, b"five");
        client_write.write_all(&sealed_5).await.unwrap();
        let (_, payload) = read_sealed_frame(&mut server_read, &key, &last_counter)
            .await
            .unwrap();
        assert_eq!(payload, b"five");
        assert_eq!(last_counter.load(Ordering::SeqCst), 5);

        let sealed_3 = seal_frame(&key, 3, 0, b"three");
        client_write.write_all(&sealed_3).await.unwrap();
        let result = read_sealed_frame(&mut server_read, &key, &last_counter).await;
        assert!(result.is_err(), "counter going backwards must be rejected");
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }
}
