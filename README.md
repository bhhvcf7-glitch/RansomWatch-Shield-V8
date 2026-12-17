# RansomWatch Shield V8

**Explainable ransomware-behavior monitoring and safe containment research prototype.**

RansomWatch observes file metadata, scores correlated behavioral changes, records evidence, and demonstrates policy-driven containment in an isolated synthetic laboratory. It is designed as a graduation-project MVP for Saudi organizations, not a replacement for endpoint protection.

## Quick start

Python 3.11+; no external Python dependencies.

```bash
python -m ransomwatch
```

Open **http://127.0.0.1:8765**. Choose the ransomware-like scenario, leave Auto-contain lab enabled, and watch the risk trajectory, evidence, alert and containment status. Export the audit report from the dashboard. The lab produces only synthetic event counts.

### Optional live observation (read-only)
Create a disposable test directory yourself, then:
```bash
python -m ransomwatch --watch ./lab-directory
```

Select **Live observation**. The sensor polls metadata once per second, detects file additions, modifications, identity-based renames and removals, and never reads file contents or suspends real processes. An existing file named `ransomwatch-canary.txt` can act as an optional marker. Use only authorized directories.

## Architecture
```mermaid
flowchart LR
  A[Read-only directory sensor] --> D[Live detector]
  B[Synthetic scenario lab] --> E[Lab detector]
  D --> F[Explainable findings]
  E --> F
  E --> G[Lab-only containment policy]
  F --> H[Local API and dashboard]
  G --> H
  F --> I[Hash-chained audit]
  G --> I
  I --> H
```

| Module | Responsibility |
|---|---|
| Python detector | Trailing 10-second window; deterministic risk index, reason codes and severity |
| Metadata sensor | Bounded directory scan, rename correlation, degraded-coverage notices |
| Scenario lab | Normal, bulk backup and suspicious synthetic fixtures |
| Local REST API | Loopback-only service, request-origin and ephemeral token checks |
| Dashboard | Risk timeline, evidence, separate live/lab views, alert feed and JSON export |
| Audit ledger | SHA-256 hash chain, bounded retention and independent verification |
| C++ / WinAPI lab | Separate cooperative pause/resume demo on a disposable, internally owned worker |

## Validation and evaluation

```bash
python -m unittest discover -s tests -v
python -m ransomwatch.evaluate
python -m ransomwatch.verify_report ransomwatch-report.json
node --check web/app.js
```

Local Python 3.12 validation: **27 passing tests**. Fixture evaluation below is deterministic; it is not an estimate of real-world accuracy.

| Fixture | Peak risk | Critical alert |
|---|---:|---|
| Normal | 9 | No |
| Bulk backup | 30 | No |
| Ransomware-like burst | 100 | Yes (batch 3) |

With the default lab policy, the final three synthetic batches are withheld. This is not a measured count of rescued files. CI is configured for Python on Windows/Linux and a separate Windows native build/run; CI results must be checked on GitHub.

## Windows native demonstration

Use CMake and a Windows C++ compiler:
```powershell
cmake -S native -B build
cmake --build build --config Release
.\build\Release\containment_lab.exe
```

The demo uses WinAPI events to cooperatively pause and resume only a worker created by the program. It accesses no external processes and takes no PID input. It is independent of the dashboard. The native binary was not executed in the Linux development environment.

## Academic and engineering documentation
- [System design, scoring and limitations](docs/architecture.md)
- [Arabic project defence and demo script](docs/defense-ar.md)
- [Operational API and security model](docs/api.md)

## Safety and limitations
This project does not execute malware, encrypt user data, recover encrypted data, isolate networks, attribute file actions to PIDs or freeze arbitrary processes. Real-world endpoint deployment requires validated telemetry, identity attribution, review of false positives, access controls, signed distribution, and incident-response integration. The risk score is a heuristic index, not an estimated probability.

The dashboard and exported audit contain aggregate telemetry only. Do not publish reports from a real organization without authorization. The hash chain is an integrity-consistency mechanism, not cryptographic proof of authenticity or completeness.
