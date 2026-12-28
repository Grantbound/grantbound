# Load, Spike & Soak Testing (`verify` `LOAD-TEST`)

> **Never guess capacity from unit tests or empty dev databases.** Ground targets in `docs/system-context.md`, run open-loop traffic against an isolated sandbox (`cloud-dev-env` + Digital Twins), fail builds on p95/p99 or error-rate threshold breaches, and vet every result with `verify` (`BENCHMARK` mode).

---

## 1. Ground Targets First (Zero Arbitrary Numbers)

Read `docs/system-context.md` (and run its read-only live telemetry script if configured) before writing a load test:
- **Current avg & peak RPS** (test at 1x peak baseline, 2x-5x breakpoint ramp, and 5x-10x spike as warranted)
- **Latency budgets:** `p50`, `p95`, `p99` ceilings for hot endpoints and background jobs
- **Error budget:** Max acceptable `5xx` / timeout rate (default `< 0.5%` or `< 1%` under peak)
- **Runtime topology:** Exact worker/replica counts, DB instance size, and connection pool ceilings (scale targets proportionally if the sandbox is smaller than production, and state the scaling ratio explicitly)

---

## 2. Hard Isolation & Blast-Radius Rules

1. **Never load-test production by default.** Run against an isolated ephemeral [`../../cloud-dev-env/SKILL.md`](../../cloud-dev-env/SKILL.md) or dedicated staging stack. Only run bounded shadow/canary load against production with explicit human authorization and an automated error-rate kill switch.
2. **Point external APIs at Digital Twins.** Stub Stripe, LLMs, email/SMS, and external webhooks locally inside the sandbox so load tests never trigger vendor rate limits, customer notifications, or surprise API bills.
3. **Seed realistic data volumes first.** A 10-row database hides missing indexes and sequential scans because everything sits in RAM. Seed table row counts matching the order of magnitude in `docs/system-context.md` (with realistic cardinality and skewed/Zipfian hot keys, not uniform sequential IDs).
4. **Reset state & preserve artifacts.** Keep load test summary JSON and saturation plots outside ephemeral sandbox storage so proof survives `tofu destroy`.

---

## 3. Choose the Right Load Profile

| Profile | Traffic Shape | Duration | What It Catches |
|---|---|---|---|
| **Baseline (PR Smoke)** | Steady `1x` peak RPS | 30-90s | Regressions in hot queries, N+1 loops, sync blocking in `async def`, serialization bloat |
| **Ramp / Breakpoint** | Step up `1x -> 2x -> 3x -> 5x` peak | 5-15m | Exact RPS knee where p95 spikes, DB connection pools saturate, or CPU/event-loop maxes out |
| **Spike** | Instant jump `0.5x -> 5x-10x -> 0.5x` | 3-5m | Cold-start lag, autoscale delay, thundering herds, pool/queue overflow, retry storms |
| **Soak / Endurance** | Steady `1x-1.5x` peak | 30-120m | Memory leaks, unclosed DB/HTTP connections, file-descriptor exhaustion, GC/event-loop drift |

---

## 4. Avoid the 4 Classic Load-Test Lies

1. **Coordinated Omission (closed-loop VU trap):** Standard virtual-user loops (`while true: request(); sleep()`) slow down automatically whenever the server gets slow, hiding queue wait time and making p99 look artificially rosy. **Default to open-loop arrival rates** (`k6` `constant-arrival-rate` / `ramping-arrival-rate`) where requests arrive on schedule regardless of server response time.
2. **Error-disguised throughput (`BENCHMARK` Q4):** A server returning instant `500` or `429` errors looks blazingly fast in RPS and p50. Always assert HTTP status AND body shape (`check()`), and fail the run if `http_req_failed` exceeds budget.
3. **Bottlenecked load generator (`BENCHMARK` Q1):** Monitor the load generator's own CPU, open file descriptors (`ulimit -n`), and ephemeral TCP ports (`TIME_WAIT`). If the generator hits 90% CPU or drops iterations (`dropped_iterations > 0`), you measured the client, not the server.
4. **Unrealistic traffic mix:** Mirror production read/write ratios, authenticated vs. anonymous paths, realistic payload sizes, and skewed hot keys (e.g., 80% of reads hitting 20% of tenants/items).

---

## 5. Monitor Both Sides During Every Run

Record alongside client latency/RPS:
- **App / Runtime:** CPU %, RSS memory slope (critical for soak tests), event-loop lag (Node/Python `asyncio`), worker threadpool saturation, GC pause time.
- **Database / Cache:** Active vs. max pool connections, lock wait counts, slow query digest (`pg_stat_statements`), cache hit rate.
- **Queues / Downstream:** Queue depth, consumer lag, DLQ count, retry rate.
- **Load Generator:** CPU %, `dropped_iterations`, socket/port errors.

---

## 6. Drop-In Blueprints

### A. `k6` Open-Loop Ramp + Hard Thresholds (Default)

Single static binary, native open-loop executors, exits non-zero automatically when any threshold fails:

```javascript
// load/api-ramp.k6.js
import http from "k6/http";
import { check } from "k6";

const BASE_URL = __ENV.TARGET_URL || "http://127.0.0.1:8000";
const PEAK_RPS = Number(__ENV.PEAK_RPS || 50);

// Safety guard: refuse production URLs unless explicitly authorized
if (/prod|production/i.test(BASE_URL) && __ENV.ALLOW_PROD_LOAD !== "true") {
  throw new Error(`Refusing to load-test ${BASE_URL} without ALLOW_PROD_LOAD=true`);
}

export const options = {
  scenarios: {
    open_loop_ramp: {
      executor: "ramping-arrival-rate",
      startRate: Math.max(1, Math.round(PEAK_RPS * 0.5)),
      timeUnit: "1s",
      preAllocatedVUs: Math.max(20, PEAK_RPS * 2),
      maxVUs: Math.max(100, PEAK_RPS * 6),
      stages: [
        { duration: "1m", target: PEAK_RPS },       // 1x peak baseline
        { duration: "2m", target: PEAK_RPS * 2 },   // 2x headroom check
        { duration: "1m", target: PEAK_RPS * 3 },   // breakpoint probe
        { duration: "30s", target: 0 },             // cool down
      ],
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],                 // < 1% errors
    http_req_duration: ["p(95)<200", "p(99)<500"],  // match docs/system-context.md
    dropped_iterations: ["count==0"],               // prove generator kept up
  },
};

export default function () {
  // Skewed hot-key selection (80% hot keys, 20% long tail)
  const itemId = Math.random() < 0.8 ? Math.floor(Math.random() * 20) + 1 : Math.floor(Math.random() * 10000) + 1;
  const res = http.get(`${BASE_URL}/api/items/${itemId}`, {
    headers: { Authorization: `Bearer ${__ENV.TEST_TOKEN || "dev-token"}` },
    tags: { endpoint: "get_item" },
  });
  check(res, {
    "status is 200": (r) => r.status === 200,
    "has valid payload": (r) => r.body && r.body.includes("id"),
  });
}
```

Run headless and save machine-readable proof:
```bash
k6 run --summary-export=.audit/load-summary.json -e TARGET_URL=http://127.0.0.1:8000 -e PEAK_RPS=50 load/api-ramp.k6.js
```

### B. `Locust` Headless Blueprint (Stateful Python / Multi-Step Flows)

Use when user journeys need Python auth flows, stateful tokens, or custom protocol clients:

```python
# load/locustfile.py
import os
import random
from locust import HttpUser, between, task

class ApiUser(HttpUser):
    wait_time = between(0.2, 0.8)

    def on_start(self) -> None:
        host = self.host or ""
        if "prod" in host.lower() and os.getenv("ALLOW_PROD_LOAD") != "true":
            raise SystemExit(f"Refusing to load-test {host} without ALLOW_PROD_LOAD=true")
        self.headers = {"Authorization": f"Bearer {os.getenv('TEST_TOKEN', 'dev-token')}"}

    @task(4)
    def read_hot_item(self) -> None:
        item_id = random.randint(1, 20) if random.random() < 0.8 else random.randint(21, 10000)
        with self.client.get(f"/api/items/{item_id}", headers=self.headers, name="/api/items/:id", catch_response=True) as res:
            if res.status_code != 200 or "id" not in res.text:
                res.failure(f"Unexpected status={res.status_code}")

    @task(1)
    def create_order(self) -> None:
        payload = {"item_id": random.randint(1, 100), "qty": 1}
        self.client.post("/api/orders", json=payload, headers=self.headers, name="/api/orders")
```

Run headless in CI/CDE:
```bash
locust -f load/locustfile.py --headless --host http://127.0.0.1:8000 -u 50 -r 10 --run-time 2m --csv .audit/locust --exit-code-on-error 1
```

---

## 7. Cadence & Shift-Left Integration

- **Hot-path PRs (DB queries, caching, async/FastAPI, auth, middleware):** Run a fast 30-60s **Baseline** check in the PR's ephemeral `cloud-dev-env` sandbox with `k6` thresholds wired to `docs/system-context.md` latency budgets.
- **Pre-release / Stage Transitions (Stage 0 -> 1 -> 2):** Run **Ramp/Breakpoint + Spike + 30-60m Soak**, record the observed breakpoint RPS and limiting resource, and update `docs/system-context.md` headroom notes.
- **When a bottleneck trips early:** Hand off directly to [`../../jstack-mode/playbooks/performance.md`](../../jstack-mode/playbooks/performance.md) Track A/B (profile to prove the limiter -> fix -> re-run the exact same load profile).
