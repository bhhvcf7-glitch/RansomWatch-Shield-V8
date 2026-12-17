# Local API and operating model

Base: `http://127.0.0.1:8765` (or the chosen port). It intentionally binds to the loopback interface only; do not expose this prototype through a reverse proxy.

| Method | Path | Result |
|---|---|---|
| GET | /api/status | Current source-separated risk, timeline, alerts, policy and coverage |
| GET | /api/session | Ephemeral session token for same-origin requests |
| GET | /api/report | Downloadable structured JSON ledger and status |
| POST | /api/lab | Start a named synthetic scenario |
| POST | /api/policy | Set lab-only automatic containment |

POST must include JSON content type, the exact local Origin, and X-Session-Token from the local session endpoint. Accepted payloads: `{"scenario":"normal"}`, `{"scenario":"backup"}`, `{"scenario":"ransomware"}`, and `{"auto":true}`.
The API rejects malformed, oversized or unauthenticated writes and disallows cross-origin access. It validates the Host header; no arbitrary path is served.

## Threat model
The application trusts the local user and local machine. Tokens and origin checks protect against common browser-driven cross-origin writes, not malicious local processes. The local read API is not a multi-user authorization system. No secrets, external network APIs or raw file content are captured. Directory metadata is temporary, and status/export do not expose filenames. The scanner skips symbolic links and Windows reparse points; it is not intended as a sandbox boundary against concurrent filesystem manipulation.

## Incident handling
Live high and critical findings are advisory. Security operations must verify the source and scope; coordinate isolation and recovery with the organization's response policy. Never infer adversary identity or file recovery from the detector alone.
