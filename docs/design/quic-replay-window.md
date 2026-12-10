# QUIC packet-number replay window and a bounded incoming queue

Status: decided, implemented in `src/quic.rs` (item 343 fix-order finding A).
Scope: the `QuicConnection` layer only (1-RTT packets after the native handshake). The
handshake packets are exchanged once per connection under the public Initial key and are not
part of the packet-number space this window tracks.

## Finding

`reader_task` opened every datagram that authenticated and delivered its `Frame::Stream`
payload to the application. Two consequences:

1. **Replay.** A captured 1-RTT datagram stays valid forever: the AEAD nonce is the packet
   number carried in the clear header, and nothing remembered which packet numbers had
   already been accepted. Re-sending the same datagram duplicates stream bytes in the
   application.
2. **Unbounded queue.** `incoming` was an `mpsc::unbounded_channel`. Nothing slowed a peer
   that sent faster than the application drained, so the process memory grew without limit.

## Decision: a sliding bitmap window (RFC 6479), 1024 packets

`ReplayWindow` keeps the largest packet number accepted and a 1024-bit bitmap of the
packets below it. A packet number is:

* **accepted** when it is new (bit clear) and no more than 1023 below the largest seen;
  a number above the largest slides the window forward (bitmap shifted by the delta);
* **replayed** when its bit is already set;
* **too old** when `largest - pn >= 1024` (the bit would have fallen off the window).

The window sits at the decrypt/accept boundary in `reader_task`, after `open_quic_packet`
succeeds and before any frame is processed or acknowledged. A rejected packet is not
acknowledged: nothing was delivered.

### Window size: 1024, relative to the packet-number space

Packet numbers are a `u64` space (2^64), so 1024 is a vanishing fraction of it; the window
only has to cover reordering and loss, not the whole space. 1024 is 2^10: it tolerates a
reordering/loss depth two orders of magnitude above what a single path realistically
produces (RFC 9002 uses a packet threshold of 3), it is one 128-byte bitmap, and its shift
cost is bounded and trivial. RFC 6479 itself discusses 1024-bit blocks as the natural
unit. A larger window buys tolerance we cannot use; a smaller one (e.g. 64) starts refusing
legitimate reordering after a burst of loss.

### Alternatives rejected

* **Largest-seen only** (`pn > largest`): drops every legitimately reordered packet, which
  is worse than the current behaviour, not better.
* **`HashSet<u64>` of every seen packet number**: unbounded memory, the exact failure mode
  the queue bound is fixing.
* **Reject any packet more than the window ahead of the largest**: an authenticated peer is
  the only party who can produce such a packet (forgeries fail the AEAD first), so the
  check would only harm a peer after a long loss burst. The bitmap shift already handles a
  jump correctly by clearing the skipped bits.
* **A full RFC 9000 ACK-range based window**: that is the sender-side loss-detection
  structure, a larger change; the receive-side replay check is the security boundary the
  finding names.

## Decision: bounded queue with backpressure, no drop

`incoming` is now a bounded `mpsc::channel(64)`. The reader sends each accepted packet's
stream payload with `reserve().await`, so when the application is slow the reader stops
reading the socket instead of growing memory. Worst case is 64 packets x the maximum UDP
payload (65,507 bytes) ~= 4 MiB per connection, independent of what the peer sends.

The ACK is sent **before** the payload is queued, so a blocked reader cannot cause the peer
to retransmit a packet we have already accepted and are holding in memory. Data is never
dropped: the packet is acknowledged only when we have it.

### Drop policy alternatives rejected

* **Oldest-drop / newest-drop**: silently loses stream bytes on a reliable transport. The
  application would see a corrupted stream with no error, which is worse than slowness.
* **Refuse the connection on overflow**: turns an application that reads slowly into a
  connection failure, and lets no legitimate slow consumer ever complete.
* **Backpressure without the ACK-first reorder**: correct but induces spurious
  retransmissions (and duplicate stream bytes, since STREAM offsets are not reassembled in
  this v1) while the queue is full.

Backpressure is the one policy that is both bounded and lossless. A peer cannot use it to
grow memory; it can only make its own delivery slower. The kernel's UDP receive buffer, not
ours, absorbs the excess and the sender's loss recovery handles it.

## Counters

`QuicConnection::stats()` returns `QuicStats`: `packets_accepted`, `packets_replayed`,
`packets_too_old`, `incoming_queue_blocks` (times the reader had to wait for the
application), `incoming_queue_high_water` (largest queue depth observed). They are atomics
(or read under the replay lock), so a metrics exporter can scrape them without disturbing
the connection.

## Tests

* `replay_window_accepts_in_order_and_mild_reorder`, `..._rejects_duplicates`,
  `..._rejects_below_the_window_edge`, `..._advances_over_a_large_jump` (unit, the window).
* `a_replayed_datagram_is_delivered_once` (behavioural: the same sealed datagram injected
  twice from the peer's socket; the application reads it once and the second read times
  out). RED on the previous code, which delivered it twice.
* `the_incoming_queue_is_bounded_and_lossless` (behavioural: 64 + 8 packets with no reader;
  the queue never exceeds 64, and after draining all 72 arrive). RED on the previous code,
  whose queue held all 72.

## Not covered (named, not hidden)

* STREAM offsets are still not reassembled (each frame is handed up whole), so a
  retransmission duplicates bytes at the application. That is the v1 stream model, not this
  window's job; the window only prevents *replays* from doing it.
* The window is per connection and not persisted; a new connection starts fresh.
* Congestion/ACK accounting still treats one ACK per data packet (the existing
  simplification), unchanged here.
