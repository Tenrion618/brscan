# architecture

One process, N worker threads, one listening socket per worker through
`SO_REUSEPORT`. Each worker has its own epoll, client pool, hold queue and
timerfd. There is no shared accept queue and no dispatch thread.

## client states

    ST_READING -> ST_REPLY -> ST_READING
    ST_READING -> ST_BODY1 -> ST_HOLD -> ST_BODY2 -> ST_FINAL_CHUNK -> ST_READING

`ST_BODY1` streams stage1 with `sendfile()`. When stage1 is done the client goes
to `ST_HOLD` with a 40 ms deadline. `ST_BODY2` sends the 127 byte tail in 16 byte
chunks; after each chunk except the last it goes back to `ST_HOLD` for 20 ms.
`ST_FINAL_CHUNK` writes the terminating `0\r\n\r\n`.

## pool

`alloc_client()` grows the pool in chunks of 128 structs. The last chunk is
truncated to `MAXCONN - pool_live`; without that, `active_clients[MAXCONN]`
overflows by up to 96 entries because 20000 is not a multiple of 128. A free
list links the unused structs; `drop()` swaps the last active entry into the
freed slot, so `active_clients` stays dense.

Each struct is about 4.2 KB, mostly the two 2 KB buffers. The body itself is not
copied: `sendfile()` reads the sealed memfd or the payload file directly.

## hold queue

The queue is a doubly linked list sorted by deadline. A tail pause can be
queued while an older stage pause is still waiting; a FIFO would make the tail
wait for the stage deadline and destroy the 20 ms margin. Insertion walks from
the tail, which is cheap because most deadlines are within 40 ms of each other.
The timerfd is always rearmed for the head. A min-heap or timing wheel is the
next step if the queue ever gets long enough for the walk to matter.

## probe

`probe` is a separate code path in the same binary. It resolves the URL, does a
non-blocking connect bounded by the overall deadline, reads chunked framing,
and feeds the body to libbrotli. `decoded_so_far` is updated after every decoder
call so the SIGSEGV handler can report how far it got. A crash before 5000 bytes
is inconclusive; a crash after it is the CVE. The handler runs on an alternate
stack and exits without unwinding.

## limits

- `MAXCONN` is per worker. 4 workers x 20000 x 4.2 KB is about 336 MB of client
  structs alone, plus 4 x 23 MB of payload if each worker builds its own memfd.
  A global connection cap belongs at the edge or in a future `--max-conns`.
- the dedupe table is global and protected by one mutex; it is fine at hundreds
  of requests per second, not at tens of thousands.
- `sendfile()` has no fallback. A filesystem that rejects it will not serve the
  payload; memfd is the safe default.

Русская версия: [ARCHITECTURE.ru.md](ARCHITECTURE.ru.md).
