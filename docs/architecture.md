# System architecture and evaluation protocol

## Problem statement
File-encryption incidents can produce correlated bursts of file modifications, renames and destruction. Monitoring these behaviors can assist triage but benign activities can exhibit similar features. The design avoids making an irreversible decision solely from a high volume of modifications.

## Research question
Can a bounded, explainable multi-signal detector distinguish scripted benign and ransomware-like fixture behaviors, while preventing unsafe automatic action on incomplete or unattributed evidence?

## Pipeline
1. Live sensor polls metadata only; lab emits synthetic telemetry.
2. Each source has an independent trailing window, retaining observations with timestamp in (t−10,t].
3. Feature contributions are computed per window; the total is clipped to 100.
4. Findings include severity, attributed evidence points, coverage and recommendation.
5. Live findings always require review. In the lab only, a complete critical finding may stop future synthetic batches when the policy is enabled.
6. Events and policy changes are captured in a session ledger and exposed through local API.

| Feature | Contribution |
|---|---|
| Changes + renames + removals | min(30, count) |
| Renames | min(20, 2 × count) |
| New suspicious suffixes | min(25, 5 × count) |
| Removals | min(10, count) |
| Existing canary modified or removed | 35 if observed |

Severity bands: normal 0–19, watch 20–44, high 45–69, critical 70–100. The feature families are correlated; weights are heuristic engineering choices, not independent likelihoods or statistically calibrated probabilities. Some benign combinations can reach critical.

## Data model and invariants
- Observations use monotonic clocks for event window calculations; UTC for display.
- Counts are nonnegative integers. Suffix changes cannot exceed creation plus rename counts.
- Incomplete scans do not infer deletes or renames; successive complete snapshots are needed to restore reliable differencing.
- Scan budget is 5,000 directory entries; detector retains at most 600 observations per source.
- Sensor and simulation remain distinct; live events cannot invoke lab containment.
- Ledger retains 10,000 records, with a dropped count and anchor to verify the retained segment. Alerts retain 100, chart 90.
- A filesystem poll is not an exact operation audit; repeated modifications between polls may be invisible, and rename identities may be unreliable on some filesystems.

## Evaluation
Run `python -m ransomwatch.evaluate` for the three deterministic fixtures. Tests exercise low-risk activity, high volume alone, correlated activity, window expiry, malformed data, partial scans, symlink skipping, rename identification, hash consistency and isolation of live response. These results are not field-validation metrics.

Next research phase: collect authorized labelled benign activity (backup, editor, build, sync); use safe synthetic telemetry for incident-like cases. Choose evaluation splits by scenario/host, measure precision/recall/FPR and alert latency with uncertainty, and document coverage gaps. A repeatable study must report sample sizes, class balance, dropped events, hardware and threshold-selection method.

## Production roadmap
- Windows sensor with a supported event provider and integrity-verified process identity (not filename or PID alone). Evaluate attribution quality and loss.
- Separate least-privilege agent and authenticated policy service; RBAC and signed policy updates.
- Test in disposable Windows VMs with authorized datasets and no production processes.
- Coordinate host isolation and recovery with an organization's incident-response workflow. Validate rollback and evidence preservation, not just detector scores.

## Platform compatibility
The scanner uses `os.stat(..., follow_symlinks=False)` rather than DirEntry.stat because the latter can return zero file IDs on Windows. Stable identities are correlated only when unique; identity-free filesystems fall back to distinct creation/removal observations.

## References
- Python OS documentation (DirEntry.stat): https://docs.python.org/3.11/library/os.html#os.DirEntry.stat
- Microsoft Learn, SuspendThread: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-suspendthread — suspending arbitrary threads can create lock-related hangs, so the native prototype uses cooperative events.
- CISA/MS-ISAC Ransomware Guide: https://www.cisa.gov/sites/default/files/publications/CISA_MS-ISAC_Ransomware%20Guide_S508C_.pdf — incident containment and coordinated response.
