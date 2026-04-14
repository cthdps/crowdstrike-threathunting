# CrowdStrike Threat ANALYST Queries

Curated CQL queries, PowerShell RTR scripts, and enrichment sources
exported from the **TraceBack** threat ANALYST platform.

> Exported: **2026-04-14**

## Stats

| Metric | Count |
|--------|-------|
| Total queries | 48 |
| CQL queries | 46 |
| PowerShell scripts | 2 |
| Hunts with queries | 6 |

## Structure

```
queries/<hunt-name>/
  README.md          # Hunt context and hypothesis
  01-query.cql       # CQL for Advanced Event Search / LogScale
  02-script.ps1      # PowerShell for RTR
enrichments/
  sources.md         # OSINT source inventory
  findings.md        # Curated threat intel findings
QUERY_INDEX.md       # Flat index of every query
```

## Tags

`T1562.001` `intel-analysis`

## Usage

Each `.cql` file is a standalone CrowdStrike query for Advanced Event Search (LogScale).
Copy into the Falcon console or run via the CrowdStrike API.

`.ps1` scripts target RTR sessions. Review before executing.

---

*Maintained by the Threat ANALYST Team via TraceBack.*
