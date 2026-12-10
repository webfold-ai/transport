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

### Unknown stream ids: open if legal, refuse and reset otherwise

A frame for an id with no state:

* **peer parity and under the cap** (`MAX_CONCURRENT_STREAMS = 128`): it is a new stream - state
  is created, and `accept_bi` returns it in arrival order.
* **anything else** (wrong parity, over the cap): the frame is dropped, counted
  (`rejected_frames`), and answered with a RESET for that id so the peer's stream fails instead
  of hanging.
* A RESET for an id with no state is ignored (nothing to reset) rather than creating state.

### FIN and RESET are per stream

FIN marks that stream's receive direction finished: queued data is still delivered, then reads
return EOF (`Ok(0)`). It does not touch the connection or any other stream. RESET discards
queued data and makes reads fail with `ConnectionReset`. `Connection::close` remains the
connection-wide shutdown (it marks every stream finished and shuts the write half).

### Per-stream buffering: bounded, reset on overflow

Each stream buffers at most 64 frames or 1 MiB. A stream past either cap is RESET (and counted,
`overflow_resets`) rather than growing. This is the smallest correct bound; true per-stream
flow control is follow-up (below).

### `read_exact`

Now loops over `read` until the buffer is full (or EOF), instead of requiring one frame to
match the buffer exactly.

## Delivered slice vs follow-up

Delivered here: real id allocation and parity, the reader task, per-stream ordered queues,
`accept_bi` that accepts the peer's streams, FIN/RESET handling, the unknown-id policy, the
per-stream cap, `read_exact`, and counters.

Named follow-up (not faked):

* **Per-stream flow control/backpressure.** Today one stream past its cap is reset; the proper
  fix is credit-based flow control (`MAX_STREAM_DATA`), so a slow consumer slows only its
  stream. The cap is a bound, not flow control.
* **Offset reassembly.** STREAM offsets are still not reassembled (each frame is handed up
  whole), so a retransmission can duplicate bytes. Separate report finding.
* **Short-buffer remainder.** A read into a buffer smaller than the payload still drops the
  tail (the report's separate finding); with `read_exact` fixed the streaming API can now be
  used correctly, but `read` keeps the old behaviour.
* **MAX_STREAMS negotiation.** The 128 cap is a constant, not negotiated with the peer.
* **Protocol versioning** for mixed-version peers, as above.
* Zero-copy: payloads are still copied per frame.

## Tests

Behavioural, over real loopback connections:

* `interleaved_writes_on_two_streams_arrive_per_stream_in_order` - each stream sees its own
  frames in its own order. RED on the previous code (the second accepted stream read the other
  stream's frame: measured `[98, 49]` where `[97, 50]` was expected).
* `fin_on_one_stream_does_not_finish_the_connection` - FIN on one stream is EOF there, the other
  stream stays open until it is finished. RED on the previous code (`finish` shut the whole
  write half: measured `BrokenPipe` on the other stream).
* `a_frame_for_a_wrong_parity_id_is_refused` - the documented unknown-id treatment.
* `concurrent_writers_never_produce_out_of_order_counters` - rewritten for eight real streams:
  each stream delivers its frames in send order and no frame is rejected as a replay.

`gossip::tests::networked_broadcast_writes_no_frame_to_an_unexpected_identity` was updated: with
a real `accept_bi`, a peer that opens no stream and closes gives `Err(UnexpectedEof)` from
`accept_bi` (or EOF on a stream it raced to accept) instead of the old immediate pair.
