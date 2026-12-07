# Phase 5.0 — Performance Report

## Frontend bundle measurements

Before route splitting, the prior build reported a warning and a 865.81 kB JavaScript chunk. The route-splitting build no longer emitted a chunk-size warning.

Current production build output:

| Asset | Minified | Gzip |
|---|---:|---:|
| Entry JS | 273.67 kB | 87.55 kB |
| Shared proxy chunk | 137.86 kB | 46.28 kB |
| Overview/Recharts route | 420.23 kB | 120.12 kB |
| Scanner route | 16.07 kB | 5.50 kB |
| Intelligence route | 7.78 kB | 2.77 kB |
| Settings route | 7.62 kB | 2.44 kB |
| History route | 5.93 kB | 2.01 kB |

The 420.23 kB Overview chunk is deferred and does not need to load for direct Scanner, Intelligence, Settings, or History navigation. This was measured after lazy React route imports and is not a claim of total application network savings across all routes.

The build completed in 873 ms and transformed 3,245 modules.

## Backend benchmark

A disposable temporary database and empty model directory were used. DNS, RDAP, TLS, provider lookup, and socket resolution were mocked or disabled.

| Operation | Measured |
|---|---:|
| Python import | 60.97 ms |
| First `/api/ready` | 45.99 ms |
| First isolated scan | 51.47 ms |
| Warm scan median, 10 samples | 11.78 ms |
| Warm scan p95, 10 samples | 14.90 ms |
| Warm scan range | 10.25–14.90 ms |

The benchmark was executed through FastAPI `TestClient`, not a networked server, and used no ML inference. It therefore does not measure inference latency or live DNS/TLS/provider latency.

## Cold-start and warm-start caveats

- Service initialization is lazy until the first database/ML service use.
- `/api/health` does not initialize the database or model.
- `/api/ready` reports database and ML availability without exposing model internals.
- The benchmark first-scan result includes database initialization and report persistence.
- SQLite and test-process host overhead can differ from a deployed server.
- No production database query-plan review or production deployment benchmark was possible under the database restriction.

## Remaining optimizations

- Replace process-local in-memory threat cache/provider state where a multi-worker deployment is required.
- Add distributed rate limiting at a trusted edge for deployments.
- Add database indexes for common search patterns only after approved query-measurement work.
- Add model-inference latency measurement in an authorized, isolated environment with a real model.
- Continue frontend route splitting; do not treat bundle chunk reduction as independent ML or API performance evidence.
