# sigma2kql run summary

- Target: `microsoft_xdr`
- SigmaHQ commit: `76e3698604b4a183c12c8f358bd106b099cc4fda`
- Last run: 2026-12-07 19:44 UTC (incremental)
- Tools: pySigma 1.5.1, pySigma-backend-kusto 1.0.1, kusto-language 12.4.1
- Validation schema: downloaded from https://xdrinternals.com/FullSchema-latest.json (215 tables) (see schema_drift.md)

| Result | Rules |
|---|---|
| Converted and valid | 1909 |
| Failed validation | 14 |
| Failed conversion | 1170 |
| Skipped | 685 |

Converted rules with wildcard comparisons rewritten to regex: 102 (see wildcard_rewrites.md)

Skipped breakdown: filtered: 685

Top conversion failures:

- No table for log source `windows/ps_script`: 150
- No table for log source `webserver`: 78
- No table for log source `windows/security`: 68
- No table for log source `windows/system`: 66
- No table for log source `proxy`: 50
- No table for log source `azure/auditlogs`: 43
- No table for log source `azure/activitylogs`: 33
- No table for log source `aws/cloudtrail`: 29
- No table for log source `windows/ps_module`: 28
- No table for log source `windows/process_access`: 25
