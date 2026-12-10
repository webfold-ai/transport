# Native stream demultiplexing: per-stream routing, FIN and RESET

Status: decided, implemented in `src/native.rs` (item 343 fix-order finding B).
Scope: the framed `open_bi`/`accept_bi` path of `transport::native`. The `raw_halves()` path is a
caller-owned byte stream and is unaffected (do not mix the two on one connection).

## Finding

The sealed frame has carried a `u32 stream_id` since it was written, but nothing on either side
used it:

* `open_bi` always assigned `stream_id = 0`, and `accept_bi` was `open_bi` - it returned a new
  pair instead of accepting the peer's stream.
* Every `SealedStreamRecv` on a connection shared one `Mutex<OwnedReadHalf>` and read the next
  frame off it, then checked `frame_stream_id != stream_id` and failed. Two logical streams
  therefore stole each other's frames (or errored); there was no routing by id at all.
* `SealedStreamSend::finish` shut down the connection's whole write half, so finishing one
  stream ended every other stream on the connection too.
* A short caller buffer silently dropped the rest of a frame, and a frame larger than the buffer
  was an error.

It was latent only because in-repo callers (the tas-lb control push, the tunnel) use one stream
per connection.

## Decision

### Ids: QUIC's bidirectional numbering

The dialer is the client and opens ids `0 mod 4`; the accepter is the server and opens
`1 mod 4`. Each side allocates `next_local_id += 4`. This lets both sides open streams on one
connection without colliding, and a frame for an id of the wrong parity is a protocol error the
receiver can name. `NativeConnection::new` now takes `is_client` (the two call sites - `connect`
and the accept loop - know it).

Rejected: a single shared counter (both sides could allocate the same id); a random id per
stream (collisions, no way to tell who may open what).

### Wire: flags in the stream word, layout unchanged

The frame plaintext stays `[u32 stream word][u64 len][payload]`. The low 30 bits of the word are
the id; bit 31 is FIN, bit 30 is RESET. So the sealed-frame byte layout, the counter/nonce
scheme and the length checks are untouched - only the meaning of the high bits is new, and a
frame with neither flag and id 0 is byte-identical to what a peer sent before.

Rejected: a new flags byte (changes the plaintext length and every reader at once); a separate
frame type (more state for two bits).

Mixed-version peers on the multiplexed path are not supported: an old receiver treats a FIN
word as a huge stream id and fails the connection. The raw-halves path is version-neutral, and
single-stream traffic with id 0 and no flags still interoperates. Protocol version negotiation
is follow-up.

### One reader task per connection

The first framed use (`open_bi` or `accept_bi`) starts a single reader task that owns the read
half, opens each frame and routes it to the stream it names. This is what makes `accept_bi`
possible at all: a stream must be discoverable before anyone holds its receive half - an
`accept_bi` that only waited while nobody read the socket could never see the first stream
(measured: it deadlocked).

`SealedStreamRecv` then reads only from its own inbox, waiting on a `Notify` (register before
check, so no wake is lost).

Rejected: having `accept_bi` read frames itself (it deadlocks against a stream reader that is
blocked in a read while a new stream waits in the queue, and it made accept and read compete
for the read lock).

### Unknown stream ids: in-order open, stale discard, refuse the rest

Each side opens ids in order (its parity + 4 each time), and ids are never reused, so the
receiver keeps one number per direction instead of remembering every closed stream:
`peer_next` (the next peer id that may open) and the local allocator. A frame for an id with no
state:

* **peer parity, id == `peer_next`, under the cap** (`MAX_CONCURRENT_STREAMS = 128` per
  direction): it is a new stream - state is created, `peer_next` advances by 4, and `accept_bi`
  returns it in arrival order.
* **peer parity, id < `peer_next`**: stale (its stream was reclaimed) - dropped and counted
  (`stale_frames`), no reset.
* **anything else** (wrong parity, an out-of-order jump, over the cap): dropped, counted
  (`rejected_frames`), and answered with a RESET so the peer's stream fails instead of hanging.
  Opens must therefore be in order; that is the documented contract, and both ends of this
  implementation follow it. An in-order id refused for the cap is also *consumed* - see below.
* A RESET for an id with no state is ignored (nothing to reset) rather than creating state.

### A cap refusal consumes the id: skip and continue

When the in-order id (`id == peer_next`) arrives while that direction is at its cap, it is
refused as above AND `peer_next` advances past it. The id is never used: no state is created,
and any later frame for it is stale. This is required because both ends allocate ids densely
and never retry a refused id - leaving `peer_next` on it makes the peer's next id (`+4`) an
out-of-order jump, refused forever even after streams are reclaimed: a permanent wedge after
one cap event. The RESET is still sent for the refused id, so the peer's stream fails at once
instead of hanging. Skipped ids are simply unused; there is no retransmit semantics because the
refusal is local (the frames were never admitted).

Rejected: accepting any `id >= peer_next` under the cap and setting `peer_next = id + 4`. It
would also unwedge the peer, but it drops the in-order contract that lets the receiver keep one
number per direction instead of remembering every closed id: a peer could open arbitrary ids,
and a stale frame for a reclaimed id becomes indistinguishable from a fresh jump. Also
rejected: advancing without sending the RESET - the peer's refused stream would wait forever
for an answer it never gets.

### Reclamation and the cap

A stream's map entry is removed once its receive side is terminal (FIN or RESET) and its send
side has been finished - `maybe_reclaim` runs on both events. The per-direction cap counts
LIVE streams (`peer_live` / `local_live`), so cycling through streams never locks a side out;
a peer that keeps 128 streams open forever still hits the cap, which is what a cap is for. A
stream half keeps its `Arc<StreamInbox>` after the map entry is gone, so a reader that already
held the half still sees its buffered data and its EOF/error. Late frames for the reclaimed id
are stale by the rule above, never a new stream.

### FIN and RESET are per stream

FIN marks that stream's receive direction finished: queued data is still delivered, then reads
return EOF (`Ok(0)`). It does not touch the connection or any other stream. RESET discards
queued data and makes reads fail with `ConnectionReset`. `Connection::close` remains the
connection-wide shutdown: it marks every stream finished, wakes every pending `accept_bi` (they
resolve with `Err(UnexpectedEof)`), wakes the reader task so it stops, and shuts the write half.

### Per-stream buffering: bounded by backpressure, never dropped

Each stream buffers at most 1024 frames or 1 MiB. When a stream is full the reader task waits
for the application to drain it (`StreamInbox::push` awaits space) instead of dropping, resetting
or growing: the data is lossless and memory is bounded. The cost is head-of-line blocking on the
connection - a stream nobody reads stalls the others - which is exactly what per-stream flow
control (follow-up) removes. The frame cap bounds per-frame bookkeeping, the byte cap bounds the
payload.

### RESET and FIN are terminal

Once a stream is reset (explicitly by the peer, or by the connection failing), every later frame
for it is discarded and reads return `ConnectionReset`; the buffered data is dropped. After FIN,
later frames are discarded too and reads drain the buffer then return EOF. Neither terminal state
is ever bypassed by a later frame - the earlier defect was `try_pop` before the terminal check,
which delivered post-reset data around the gap.

### `read_exact`

Now loops over `read` until the buffer is full (or EOF), instead of requiring one frame to
match the buffer exactly.

## Delivered slice vs follow-up

Delivered here: real id allocation and parity, the reader task, per-stream ordered queues,
`accept_bi` that accepts the peer's streams, FIN/RESET handling, the unknown-id policy, the
per-stream cap, `read_exact`, and counters.

Named follow-up (not faked):

* **Per-stream flow control.** Today a full stream backpressures the whole connection
  (head-of-line); the fix is credit-based flow control (`MAX_STREAM_DATA`), so a slow consumer
  slows only its stream.
* **Offset reassembly.** STREAM offsets are still not reassembled (each frame is handed up
  whole), so a retransmission can duplicate bytes. Separate report finding.
* **Short-buffer remainder.** Fixed in round 1: `SealedStreamRecv` keeps the tail of a payload
  that did not fit and serves it on the next read.
* **MAX_STREAMS negotiation.** The 128 cap is a constant, not negotiated with the peer.
* **Protocol versioning** for mixed-version peers, as above.
* Zero-copy: payloads are still copied per frame.
* `open_bi` after the connection died now fails instead of creating an inbox that never gets a
  terminal state (round 1 non-gating note): the registration checks `closed` under the map lock.

## Tests

Behavioural, over real loopback connections:

* `interleaved_writes_on_two_streams_arrive_per_stream_in_order` - each stream sees its own
  frames in its own order. RED on the previous code (the second accepted stream read the other
  stream's frame: measured `[98, 49]` where `[97, 50]` was expected).
* `fin_on_one_stream_does_not_finish_the_connection` - FIN on one stream is EOF there, the other
  stream stays open until it is finished. RED on the previous code (`finish` shut the whole
  write half: measured `BrokenPipe` on the other stream).
* `a_frame_for_a_wrong_parity_id_is_refused` - the documented unknown-id treatment.
* `concurrent_writers_never_produce_out_of_order_counters` - eight real streams: each stream
  delivers its frames in send order and no frame is rejected as a replay.
* `a_reset_stream_never_delivers_later_frames` - a frame after RESET is discarded, reads end in
  `ConnectionReset` (round 1 review G1).
* `close_wakes_a_pending_accept` - a parked `accept_bi` resolves within the bound after
  `close()` (round 1 review G2).
* `streams_are_reclaimed_and_the_cap_counts_live_streams` - 200 sequential streams on one
  connection, with the live maps bounded at the end (round 1 review G3).
* `a_refused_stream_id_does_not_wedge_the_peer_sequence` - a cap refusal advances `peer_next`,
  and the peer's next id is accepted once room frees (round 2, fix forward).
* `repeated_cap_refusals_do_not_accumulate` - four refusals in a row each advance the expected
  id; the fifth id is accepted after one stream closes.
* `dense_allocation_past_the_cap_stays_usable` - 136 ids against a 128 cap: the eight extras
  are refused and skipped, the live count stays at the cap, and the connection accepts the
  peer's next eight ids after eight streams close.

`gossip::tests::networked_broadcast_writes_no_frame_to_an_unexpected_identity` was updated: with
a real `accept_bi`, a peer that opens no stream and closes gives `Err(UnexpectedEof)` from
`accept_bi` (or EOF on a stream it raced to accept) instead of the old immediate pair.
