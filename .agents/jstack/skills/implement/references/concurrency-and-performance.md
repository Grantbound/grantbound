# Concurrency, Locking Safety & Code-Level Performance

Load this reference whenever implementing shared mutable state, mutexes/locks, queues, background workers, multi-replica services, or hot-path optimizations under `implement` (`FEATURE`, `TDD`, `REFACTOR`, or `SCAFFOLD`).

## 1. Separate Before Serializing (First Rule of Concurrency)

Before reaching for a mutex or lock, ask whether sharing can be eliminated:
1. **Isolate state per actor/request/worker:** Pass immutable values, give each parallel worker its own key/file/worktree, and merge results at read time.
2. **Use atomic primitives or the database:** Prefer atomic counters, immutable snapshots, or a single database transaction over an in-process mutex.
3. **Serialize only for a true domain invariant:** Use a lock only when multiple concurrent actors genuinely must coordinate on one shared mutable resource.

## 2. Mutex & Locking Safety Rules

Whenever you must hold a lock:
- **Never hold a lock across I/O or `await`:** Network requests, database queries, disk writes, sleeps, and RPCs can stall for seconds. Compute or fetch outside the lock, acquire the lock only to mutate in-memory state, and release immediately.
- **Never mix thread locks with an async event loop:** Acquiring a blocking `threading.Lock` (Python) or OS mutex inside an async coroutine/event-loop thread freezes every other task on that loop and can deadlock if the lock holder awaits the loop. Use `asyncio.Lock` (or offload blocking work to a dedicated thread pool).
- **Enforce a strict global lock order:** If code ever acquires Lock A and Lock B, every code path in the repo MUST acquire them in the exact same order (for example, sorted by resource ID or fixed hierarchy). Inconsistent lock ordering guarantees deadlocks under load.
- **Always release via scope guards / `with` / `try-finally`:** Never pair manual `.acquire()` and `.release()` without a context manager or `finally` block; an early return or exception will leak the lock forever.
- **Keep critical sections tiny and non-reentrant-safe:** Prefer non-reentrant locks where possible so accidental recursive re-acquisition fails loudly during testing instead of hiding design bugs.
- **Verify non-trivial lock protocols formally:** For multi-step lease, leader-election, or distributed locking state machines, model and check `NoDeadlock` and safety invariants via [`../../formal-verification/SKILL.md`](../../formal-verification/SKILL.md) (TLA+/TLC).

## 3. Race Conditions, DB Locks & Distributed Coordination

- **Eliminate TOCTOU (check-then-act) races:** Reading `balance`, checking `balance >= amount` in app memory, and then writing `balance - amount` races under concurrency. Push the check into an atomic operation:
  - **Conditional SQL update (CAS):** `UPDATE accounts SET balance = balance - $1, version = version + 1 WHERE id = $2 AND balance >= $1 AND version = $3 RETURNING balance;`
  - **Unique constraints:** Enforce idempotency keys and uniqueness in the database, not with a pre-insert `SELECT`.
- **Queue/job claiming without lock contention:** Use `SELECT ... FOR UPDATE SKIP LOCKED` in PostgreSQL so competing workers grab distinct rows cleanly instead of blocking each other.
- **Single-process locks do NOT work across workers or replicas:** An in-process `asyncio.Lock`, `threading.Lock`, or Go `sync.Mutex` protects only one OS process. Under multi-worker Uvicorn/Gunicorn, Kubernetes pods, or Cloud Run containers:
  - Use **PostgreSQL row locks** (`FOR UPDATE`) or **advisory locks** (`pg_try_advisory_xact_lock`) when state lives in Postgres.
  - Use **lease-based distributed locks with a TTL AND a monotonic fencing token** when coordinating external side effects. Always check the fencing token on the target store; a TTL alone cannot stop a GC-paused holder from writing stale data after its lease expires.

## 4. Backpressure, Bounded Concurrency & Graceful Shutdown

- **Bound every queue, pool, and fan-out:** Never spawn unbounded tasks/goroutines/threads from user input or queue size. Cap concurrency with a semaphore or worker pool and bounded queue capacity; reject or shed excess load explicitly (`429` / `503`) before OOM.
- **Drain cleanly on `SIGTERM`:** Stop accepting new work, flip `/ready` to `503`, wait up to a bounded shutdown timeout for in-flight requests/jobs to finish, flush logs/traces, and close DB/HTTP pools cleanly.

## 5. Code-Level Performance Discipline

Never optimize speculatively. Follow [`../../jstack-mode/playbooks/performance.md`](../../jstack-mode/playbooks/performance.md) (profile first, vet with `verify` `BENCHMARK`, and prove wins with `>= 5` alternating A/B runs):

1. **Apply the 7 ordered performance mantras (cheapest first):**
   1. Don't do it (delete unnecessary work)
   2. Don't repeat it (memoize, cache, deduplicate in-flight requests)
   3. Do less (select only needed columns, narrow JSON payloads, add DB indexes, trim allocations)
   4. Do later (lazy-load or defer off the critical request path)
   5. Do unseen (precompute or move to async worker/queue)
   6. Do concurrently (bounded parallel fan-out for independent I/O)
   7. Do cheaper (better algorithm/data structure or lower-level primitive)
2. **Everyday hot-path habits while coding:**
   - **Eliminate N+1 queries:** Batch reads (`WHERE id = ANY($1)` / eager joins / DataLoader) instead of querying inside a loop.
   - **Stream large payloads:** Never buffer multi-megabyte CSV/JSON/file downloads completely in RAM when streaming iterators work.
   - **Hoist invariant work out of loops:** Compile regexes, parse static schemas, and build lookup sets/maps once at module or request setup instead of inside inner loops.
   - **Reuse clients and pools:** Keep persistent HTTP clients (connection keep-alive) and DB connection pools across requests rather than paying TCP/TLS handshakes per call.
   - **Check DB plans on new queries:** Run `EXPLAIN ANALYZE` on queries touching growing tables and set `statement_timeout` + `idle_in_transaction_session_timeout` (see [`../../architect/references/scaling.md`](../../architect/references/scaling.md)).
