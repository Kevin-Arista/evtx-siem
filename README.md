# etw-Based SIEM

> A lightweight SIEM in Python that ingests Windows `.evtx` logs, normalizes them into a hybrid schema, and runs detections and correlations across files—paired with an AI layer that explains alerts rather than deciding them. Divided into two phases: **Fundamental** and **AI-Integration**.

> **Current Status:** Fundamental Phase (`ingest -> normalize -> store -> detect -> correlate -> explain`)

---

## Why This Project

Security analysts often receive a pile of `.evtx` files (Security, System, Sysmon, PowerShell) and need answers to questions that span multiple log channels:

- _Did those failed logons (`4625`) end in a successful one (`4624`)?_
- _What did that user execute after logging in?_
- _Which parent process spawned PowerShell, and what network connections or files did it touch next?_
- _What process injected a DLL (`Sysmon EID 8` / `10`) into a temporary process?_
- _What happened 5 minutes before and after the alert occurred?_

Once the Fundamental SIEM is built, the project expands into **AI & ML Integration**:

- **LLM Alert Triage:** Summarizing correlated event timelines with strict record ID citations to reduce Tier 1/2 alert fatigue.
- **Anomaly Detection:** Employing Isolation Forest models to baseline normal parent-child process trees and flag rare executions.

---

## Architecture

```
            ┌─────────────────────────────┐
            │  evtx/: collect .evtx logs  │ all inside same single folder
            └────────────┬────────────────┘
                         ▼
      ┌──────────────────────────────────────────┐
      │  ingest.py: Schema on Write/Read Hybrid  │
      └──────────────────┬───────────────────────┘
                         ▼
            ┌─────────────────────────────────┐
            │  siem.duckdb: 'events' table    │  one table, shared columns + JSON column
            └────────────┬────────────────────┘
          ┌──────────────┼───────────────────┐
          ▼              ▼                   ▼
   ┌────────────┐  ┌──────────────────┐   ┌──────────────┐
   │ Detections │  │   Correlation    │   │  Outputs     │
   │ YAML+SQL / │─▶│  process tree   │──▶│  CLI report  │
   │ Sigma      │  │  triage + speed  │   │  Parquet     │
   └────────────┘  │ session tracking │   └──────────────┘
                   └────────┬─────────┘
                            ▼
                     ┌──────────────┐
                     │  AI layer    │  summaries, triage, NL→SQL, reports
                     └──────────────┘
```

### Design Principles

**Fundamental Phase**

1. **One all-encompassing `events` table:** All `.evtx` logs share `System.*` keys, enabling fast column pruning and partitioning in DuckDB.
2. **Detections as code:** Detection rules live as `.yml` Sigma rules inside `rules/`, compiled via `pySigma` into DuckDB SQL.
3. **Schema-on-Write / Schema-on-Read Hybrid:** Core envelope metadata is typed for fast indexing, while variable payloads remain flexible JSON.

**AI-Integration Phase**

1. **Rules detect, AI explains:** Deterministic Sigma/SQL logic triggers alerts; the LLM never creates or dismisses an alert on its own.
2. **Every claim is traceable:** Every AI summary or timeline narrative must cite exact `record_id` values from DuckDB.

---

## Tech Stack

| Layer                      | Tool                                                                                                      |
| :------------------------- | :-------------------------------------------------------------------------------------------------------- |
| **Language**               | Python 3.11+                                                                                              |
| **`.evtx` Parsing**        | [`python-evtx`](https://pypi.org/project/python-evtx/)                                                    |
| **Storage & Query Engine** | [DuckDB](https://duckdb.org/)                                 |
| **Detection Rules**        | YAML + SQL, [Sigma](https://github.com/SigmaHQ/sigma) via [`pySigma`](https://github.com/SigmaHQ/pySigma) |

---

## Hybrid Schema

```sql
CREATE OR REPLACE TABLE events (
    event_hash      VARCHAR        PRIMARY KEY, -- SHA-256 hash of envelope + payload
    provider        VARCHAR        NOT NULL,
    event_id        UBIGINT        NOT NULL,
    timestamp       TIMESTAMP      NOT NULL,
    record_id       UBIGINT        NOT NULL,
    channel         VARCHAR        NOT NULL,
    computer        VARCHAR        NOT NULL,
    event_data      JSON           DEFAULT NULL,
    user_data       JSON           DEFAULT NULL
);
```

---

## Usage

Commands: `ingest`, `run`, `timeline`, `explain`

```bash
# 1. Ingest a file or folder of .evtx logs into DuckDB (auto-creates or appends)
python siem.py ingest --log <log-path> --db <db-path>

# 2. Run a single Sigma rule or an entire directory of rules and write matches to an alerts table
python siem.py run --rule <detection-path> --db <db-path>

# 3. Build a process timeline for a host given a time window or specific record_id
python siem.py timeline --host <hostname> --from <timestamp> --to <timestamp>
python siem.py timeline --host <hostname> --recordID <eventRecordID>

# 4. Use the AI layer to summarize an alert referencing it's surrounding context
python siem.py explain --alert 42
```

---

## Directory Structure

```text
.
├── evtx/              # Windows Event Log files (.evtx)
├── db/                # DuckDB database files (.duckdb)
├── rules/             # Sigma detection rules (.yml)
├── modules/
│   ├── ingest.py      # Parses .evtx into DuckDB with SHA-256 deduplication
│   ├── run.py         # Translates Sigma via pySigma and executes detections
│   └── timeline.py    # Correlates process trees & user sessions around alerts
└── siem.py            # CLI entry point (ingest, run, timeline, explain)
```

---


## Developer Notes

### Data Prunning During Data Collection

- During data collection, we will focus on the events whose main event logging is based on the `EventData` and the `UserData` details. Therefore we will be ommittintg `BinaryData` and `DebugData`-based events. This is because majority of anomaly detection techniques are based on analyzing and correlating `EventData` and `UserData` fields. When ingesting logs, those without a `EventData` or `UserData` field will be dropped and not normalized into our SIEM's database.

### Schema-on-Write vs. Schema-on-Read Hybrid

- **Schema-on-Write:** Enforces strict column types before storage. Used here for the `System` envelope (`provider`, `event_id`, `timestamp`, `record_id`, `computer`) so DuckDB can prune partitions and filter millions of rows in milliseconds.
- **Schema-on-Read:** Stores raw/semi-structured payloads as-is and parses fields at query time. Used here for `event_data` and `user_data` (`JSON` columns) because different Windows providers have hundreds of varying keys (e.g., noisy DNS queries vs. detailed Sysmon process events).

### Parsing EVTX NDJSON & Case Sensitivity

- When normalizing `.evtx` records into DuckDB with `read_json()`, implicit `STRUCT` inference can fail or collide because SQL column names are case-insensitive (e.g., `ProcessGUID` vs. `ProcessGuid`).
- Explicitly reading payloads as `JSON` (`columns = {'Event': 'JSON'}`) prevents schema collisions across different providers and safely fills missing keys as `NULL` rather than dropping events.

### Deduplication Strategy (`TODO`)

- Re-ingesting overlapping `.evtx` exports can create duplicate alerts. Generate a deterministic `event_hash` (SHA-256) over the normalized envelope fields plus the canonicalized `event_data`/`user_data` JSON string and enforce it as the `PRIMARY KEY` (`INSERT OR IGNORE`).

---

## Safety Notes

- Only analyze logs you own or that are published for security research.
- Never commit real logs or databases containing PII/credentials (`logs/` and `*.duckdb` are git-ignored).
- Execute Atomic Red Team simulations and malware artifacts strictly inside isolated, non-networked lab VMs.

---

## References

- [Microsoft: Windows Security Audit Events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/security-auditing-overview)
- [Microsoft Sysinternals: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [SigmaHQ Rule Repository](https://github.com/SigmaHQ/sigma)

---

## License

MIT
