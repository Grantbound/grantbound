# Python `asyncio` & FastAPI Implementation Guide

Load this reference whenever writing, fixing, or optimizing Python `async`/`await`, `asyncio`, or FastAPI services under `implement`. Pair with [`custom-linters.md`](custom-linters.md) to enforce these rules mechanically via Ruff and AST checks.

## 1. FastAPI `async def` vs `def` & Event-Loop Safety

FastAPI runs `async def` endpoints directly on the single asyncio event loop, and runs plain `def` endpoints in an AnyIO worker threadpool.

- **Never block the event loop inside `async def`:** Calling `requests.get`, `time.sleep`, sync `psycopg2`/sync SQLAlchemy, heavy `open()` file I/O, or CPU-heavy loops (hashing, PDF/image rendering, large pandas transforms) inside `async def` stalls *every* concurrent request on that worker.
- **Pick the right execution path:**
  - True async I/O (`httpx.AsyncClient`, `asyncpg`, async SQLAlchemy, `redis.asyncio`) -> use `async def`.
  - Sync I/O library with no async driver -> declare the FastAPI route as plain `def` OR wrap the blocking call with `await asyncio.to_thread(fn, ...)` (bounded by threadpool size).
  - CPU-bound work (bcrypt/Argon2, ML inference, compression, big JSON/CSV parsing) -> offload to a `ProcessPoolExecutor` or dedicated background worker (never block the event loop, and remember Python's GIL limits thread scaling for CPU work).
- **Never use `threading.Lock` inside `async def`:** Use `asyncio.Lock` for in-process async critical sections, and never hold any lock across `await` I/O calls.

## 2. Structured Concurrency, Timeouts & Cancellation Safety

- **Prefer `asyncio.TaskGroup()` (Python 3.11+) over bare `asyncio.gather()`:** `TaskGroup` automatically cancels sibling tasks and surfaces `ExceptionGroup` if one task fails, preventing orphaned background tasks.
- **Always bound fan-out concurrency:** Never run `asyncio.gather(*(fetch(x) for x in items))` on an unbounded list. Cap in-flight tasks with `asyncio.Semaphore(limit)`:
  ```python
  sem = asyncio.Semaphore(10)

  async def bounded_fetch(client: httpx.AsyncClient, url: str) -> bytes:
      async with sem:
          async with asyncio.timeout(5.0):
              resp = await client.get(url)
              resp.raise_for_status()
              return resp.content
  ```
- **Set explicit timeouts everywhere:** Wrap outbound calls in `asyncio.timeout(seconds)` (Python 3.11+) and configure connect/read/write/pool timeouts on `httpx.Timeout(...)`.
- **Never swallow `asyncio.CancelledError`:** In Python 3.8+, `CancelledError` inherits from `BaseException` (not `Exception`), so `except Exception:` is safe, while bare `except:` or `except BaseException:` breaks cancellation and hangs shutdown. If you must run cleanup on cancellation, always re-raise:
  ```python
  try:
      await work()
  except asyncio.CancelledError:
      await cleanup()
      raise
  ```

## 3. Background Task Traps (GC & Durability)

- **Strong-reference trap with `asyncio.create_task()`:** The event loop holds only a *weak* reference to scheduled tasks; a fire-and-forget `asyncio.create_task(coro())` can be garbage-collected mid-flight! Store references in a module/app set and discard on completion:
  ```python
  background_tasks: set[asyncio.Task[object]] = set()

  def spawn_tracked(coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
      task = asyncio.create_task(coro)
      background_tasks.add(task)
      task.add_done_callback(background_tasks.discard)
      return task
  ```
- **FastAPI `BackgroundTasks` is in-process and ephemeral:** Use it only for best-effort, fast work that is safe to lose on crash/redeploy (for example, non-critical metrics). For emails, billing webhooks, or anything that cannot be lost, write to a database Transactional Outbox or durable queue (Pub/Sub, Redis Streams, Celery/Temporal/Restate).

## 4. FastAPI Lifespan, Dependencies & Async DB/HTTP Clients

- **Use `lifespan` (never deprecated `@app.on_event`):** Create shared pools (`httpx.AsyncClient`, DB `AsyncEngine`, Redis pool) once on startup and close them cleanly on shutdown:
  ```python
  from contextlib import asynccontextmanager
  import httpx
  from fastapi import FastAPI

  @asynccontextmanager
  async def lifespan(app: FastAPI):
      app.state.http = httpx.AsyncClient(
          timeout=httpx.Timeout(connect=3.0, read=10.0, write=10.0, pool=5.0),
          limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
      )
      try:
          yield
      finally:
          await app.state.http.aclose()

  app = FastAPI(lifespan=lifespan)
  ```
- **One `AsyncSession` per request, never shared across concurrent tasks:** SQLAlchemy's `AsyncSession` is NOT concurrency-safe. Inject a fresh session per request via `Depends(get_session)`. If you fan out DB queries concurrently inside one request, each concurrent task must open its own session from `async_sessionmaker`.
- **Configure async DB pools cleanly:** Set `pool_pre_ping=True`, explicit `pool_size` + `max_overflow`, `expire_on_commit=False` (prevents accidental sync lazy-load `MissingGreenlet` crashes after `commit()`), and use explicit `selectinload`/`joinedload` instead of ORM lazy loading.
- **Validate boundaries with Pydantic v2:** Use typed Pydantic v2 models (`ConfigDict(extra="forbid")` on strict request schemas) and explicit `response_model` so internal fields or secrets never leak.

## 5. Multi-Worker Uvicorn / Gunicorn Safety

- **Zero shared in-process state across workers:** Running `uvicorn --workers 4` or `gunicorn -k uvicorn.workers.UvicornWorker` spawns separate OS processes. Module-level caches, rate-limit dicts, and `asyncio.Lock` instances are *not* shared across workers. Put shared locks, rate limits, and idempotency keys in PostgreSQL or Valkey/Redis.
- **Testing FastAPI async endpoints cleanly:** Use `httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")` with `pytest-asyncio` (or `anyio`) and override DB/external dependencies explicitly rather than monkeypatching internals.
