## Repository contents and large files

This repository excludes the local SQLite database, generated incident reports, Python cache files, and CICIDS dataset ZIP archives. Dataset instructions are in `data/datasets/README.md`. Model `.pkl` files use Git Large File Storage (Git LFS); install Git LFS before cloning if you need the model artifacts.

# AI SOC Analyst Project Model

Standalone local AI SOC dashboard. The frontend is vanilla JavaScript; the local API is Node.js; detection, scoring, training, and SQLite persistence use Python and scikit-learn.

## Run it

From this folder, start the dashboard:

```powershell
node server.js
```

Open `http://127.0.0.1:5173`. On first launch, create a local analyst username and password (12 or more characters). Passwords are salted and hashed; session tokens are stored as hashes in SQLite. The app is bound to localhost.

Model training requires Python 3 and scikit-learn. The project uses the bundled runtime installed on this machine; if `python` is not the intended interpreter, set `PYTHON` before starting Node.

## Detection and model training

Dataset Manager imports the complete CICIDS2017 cleaned CSV from `data/datasets/cicids2017/archive (1).zip` into the typed SQLite table `cicids2017_rows`. The ZIP has 2.52 million labeled rows across seven classes and is streamed during import without extracting a second CSV file. Use **Import all rows to SQLite** to populate the table; then **Train from SQLite** samples up to 20,000 rows per class (93,241 records in the current model run), fits a 100-tree multiclass Random Forest and benign-only 100-tree Isolation Forests, and saves artifacts under `data/models/`.

The page displays this machine's held-out results and the Isolation Forest recall/false-positive measurements. They describe the sampled dataset evaluation only; they are not production guarantees. The current run measured 99.82% full-feature RF accuracy and 91.28% accuracy for the two-feature live model. The latter only has destination port and connection duration, so it has substantially less context than full CICIDS flow records. The current live-feature Isolation Forest attack recall was low (0.04% at the configured 0.65 threshold); treat its anomaly flags as supplemental signals, not complete attack coverage.

The **Safe attack-scenario simulator** selects an included labeled record and sends its features through the same classifier, risk scoring, MITRE mapping, alert creation, and analyst workflow. It does not transmit attack traffic. The page shows both the dataset label and the model's prediction so misclassifications are visible.

The **Classify a CICIDS flow record** form accepts a feature JSON object. Predictions enter the event/alert pipeline and can be reported on and reviewed by an analyst. Missing full-flow fields use training medians; sparse features reduce the evidence available to the model.

## Live collection and scan scope

**Live TCP Flow Detection** polls established connections from the local Windows socket table every five seconds, scores the available connection metadata with the two-feature model, and records state changes and recommendations. **Live Local Ports** lists current TCP listeners and UDP-bound endpoints from Windows. These are local OS table snapshots; they do not inspect packet payloads, count every packet, or see connections that begin and end between polls. Full packet capture needs a correctly installed and permissioned Windows capture driver, which is not bundled here.

The local baseline scan checks Windows Firewall/Defender posture, RDP and SMBv1 settings, selected wildcard-bound administrative listeners, and the project source/server configuration. Its percentage is the portion of configured checks that passed. A 100% result only means the configured checks passed; it is not a full CVE, malware, or penetration scan.

## Ingestion and integrations

- Windows Security events can be polled on demand from the Events view. Access to the Security log depends on the Windows account's permissions.
- Linux/syslog-compatible records can be posted to `POST /api/connectors/syslog`; generic normalized records can use `POST /api/ingest`.
- Optional Wazuh polling expects `WAZUH_API_URL` to point to a JSON alert-feed URL and `WAZUH_API_TOKEN` to contain a bearer token. Set these in the server environment before starting Node; the secret is not stored in SQLite or sent to the browser.
- CloudTrail and Azure Sentinel connectors and federated Google/Facebook/X login are not configured or implemented in this local prototype. The paper lists cloud/RL integrations as future work. This version uses a local analyst account.

## Risk, response, reports, and storage

Alerts include RF/IF output, 0–100 risk, severity, and a MITRE ATT&CK mapping. The default paper risk formula uses severity, heuristic signal, model confidence, and an optional target-IP multiplier (1.0–1.5). Settings saves the model review threshold and asset multipliers.

Every proposed response requires an analyst decision. **Approve simulated** records the decision and audit details; it does not block a connection or modify Windows Firewall. Reports are generated from stored alerts, saved as PDFs in `reports/`, and indexed in SQLite.

The database file is `data/soc_analyst.sqlite3`. The imported dataset table contains an integer record ID, `attack_type`, and 52 numeric feature columns (`f_000` through `f_051`); the `dataset_imports` catalog records the original archive/CSV, the original feature-name order, row count, and import status. Training reads this table, not the ZIP. Import commits in batches to a staging table before swapping it into place. To inspect it, open the `.sqlite3` file in DB Browser for SQLite and choose **Browse Data → cicids2017_rows**. These queries show the total and per-label row counts:

```sql
SELECT COUNT(*) FROM cicids2017_rows;
SELECT attack_type, COUNT(*) FROM cicids2017_rows GROUP BY attack_type ORDER BY attack_type;
```

Important tables include:

- `cicids2017_rows`, `dataset_imports`: imported Kaggle flow rows and source/import metadata
- `events`, `alerts`: normalized telemetry and model findings
- `live_flow_states`, `port_snapshots`, `port_snapshot_batches`: local connection/port snapshots
- `model_training`, `predictions`, `model_feedback`: model runs, predictions, and analyst feedback
- `containment_audit`, `audit_ledger`: analyst decisions and append-only hashed audit entries
- `reports`, `system_settings`, `analysts`, `sessions`: reports, risk settings, and local access
- `scan_runs`, `response_audit`: baseline scan and legacy prediction-response records

Nova answers local dashboard questions without an API key. Set `OPENAI_API_KEY` before starting the server if optional online search is desired.
## Repository contents and large files

This repository excludes the local SQLite database, generated incident reports, Python cache files, CICIDS dataset ZIP archives, and `data/models/cicids2017_live_rf.pkl` (over 100 MB). The other model artifacts are included. See `data/datasets/README.md` for dataset setup. The large live model can be regenerated with the documented training workflow.
