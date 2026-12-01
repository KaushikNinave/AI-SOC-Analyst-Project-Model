import csv
import hashlib
import hmac
import ipaddress
import json
import math
import os
import pickle
import random
import secrets
import sqlite3
import sys
import uuid
import zipfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("AI_SOC_DB_PATH", str(ROOT / "data" / "soc_analyst.sqlite3")))
MODEL_PATH = ROOT / "data" / "models" / "cicids2017_rf.pkl"
LIVE_MODEL_PATH = ROOT / "data" / "models" / "cicids2017_live_rf.pkl"
IF_MODEL_PATH = ROOT / "data" / "models" / "cicids2017_isolation_forest.pkl"
LIVE_IF_MODEL_PATH = ROOT / "data" / "models" / "cicids2017_live_isolation_forest.pkl"
DATASET_PATH = ROOT / "data" / "datasets" / "cicids2017" / "archive (1).zip"
CSV_NAME = "cicids2017_cleaned.csv"
LIVE_FEATURE_NAMES = ["Destination Port", "Flow Duration"]
RISK_WEIGHTS = {"severity": 0.30, "heuristic": 0.40, "ml_confidence": 0.30}
MITRE_MAP = {
    "Brute Force": ("T1110", "Brute Force", "Credential Access"),
    "Port Scanning": ("T1046", "Network Service Discovery", "Discovery"),
    "DoS": ("T1499", "Endpoint Denial of Service", "Impact"),
    "DDoS": ("T1498", "Network Denial of Service", "Impact"),
    "Web Attacks": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "Bots": ("T1071", "Application Layer Protocol", "Command and Control"),
    "Normal Traffic": ("T0000", "Benign Traffic", "None"),
}


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.executescript("""
      CREATE TABLE IF NOT EXISTS port_snapshot_batches(id INTEGER PRIMARY KEY, captured_at TEXT NOT NULL, fingerprint TEXT NOT NULL, endpoint_count INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS port_snapshots(id INTEGER PRIMARY KEY, captured_at TEXT NOT NULL, protocol TEXT NOT NULL, local_address TEXT NOT NULL, port INTEGER NOT NULL, process_id INTEGER, state TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_ports_time ON port_snapshots(captured_at);
      CREATE TABLE IF NOT EXISTS model_training(id INTEGER PRIMARY KEY, trained_at TEXT NOT NULL, dataset TEXT NOT NULL, rows_used INTEGER NOT NULL, classes_json TEXT NOT NULL, metrics_json TEXT NOT NULL, model_path TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS dataset_imports(dataset_id TEXT PRIMARY KEY, dataset_name TEXT NOT NULL, source_archive TEXT NOT NULL, source_csv TEXT NOT NULL, table_name TEXT NOT NULL, label_column TEXT NOT NULL, feature_columns_json TEXT NOT NULL, row_count INTEGER NOT NULL DEFAULT 0, imported_at TEXT, status TEXT NOT NULL, details TEXT);
      CREATE TABLE IF NOT EXISTS predictions(id INTEGER PRIMARY KEY, predicted_at TEXT NOT NULL, predicted_label TEXT NOT NULL, confidence REAL NOT NULL, is_attack INTEGER NOT NULL, features_json TEXT NOT NULL, response_recommendation TEXT NOT NULL, analyst_status TEXT NOT NULL DEFAULT 'PENDING');
      CREATE TABLE IF NOT EXISTS response_audit(id INTEGER PRIMARY KEY, recorded_at TEXT NOT NULL, prediction_id INTEGER, action TEXT NOT NULL, analyst_status TEXT NOT NULL, notes TEXT);
      CREATE TABLE IF NOT EXISTS live_flow_states(flow_key TEXT PRIMARY KEY, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, closed_at TEXT, is_active INTEGER NOT NULL, protocol TEXT NOT NULL, local_address TEXT NOT NULL, local_port INTEGER NOT NULL, remote_address TEXT NOT NULL, remote_port INTEGER NOT NULL, destination_port INTEGER NOT NULL, flow_duration_seconds REAL NOT NULL, process_id INTEGER, predicted_label TEXT NOT NULL, confidence REAL NOT NULL, is_attack INTEGER NOT NULL, response_recommendation TEXT NOT NULL, prediction_id INTEGER);
      CREATE INDEX IF NOT EXISTS idx_live_flows_active ON live_flow_states(is_active,last_seen_at);
      CREATE TABLE IF NOT EXISTS scan_runs(id INTEGER PRIMARY KEY, scanned_at TEXT NOT NULL, score INTEGER, status TEXT, details_json TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, event_key TEXT NOT NULL UNIQUE, observed_at TEXT NOT NULL, source TEXT NOT NULL, event_type TEXT NOT NULL, source_address TEXT, target_address TEXT, protocol TEXT, destination_port INTEGER, payload_json TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, alert_key TEXT NOT NULL UNIQUE, event_id INTEGER NOT NULL REFERENCES events(id), created_at TEXT NOT NULL, category TEXT NOT NULL, confidence REAL NOT NULL, anomaly_score REAL NOT NULL, risk_score INTEGER NOT NULL, severity TEXT NOT NULL, mitre_id TEXT NOT NULL, mitre_name TEXT NOT NULL, tactic TEXT NOT NULL, compatibility_state TEXT NOT NULL, asset_multiplier REAL NOT NULL, response_status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL', recommendation TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(response_status,created_at);
      CREATE TABLE IF NOT EXISTS containment_audit(id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id), recorded_at TEXT NOT NULL, analyst TEXT NOT NULL, action TEXT NOT NULL, previous_status TEXT NOT NULL, new_status TEXT NOT NULL, details_json TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id), filename TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, size_bytes INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS system_settings(setting_key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS connector_state(connector_id TEXT PRIMARY KEY, connector_type TEXT NOT NULL, status TEXT NOT NULL, last_seen_at TEXT, config_json TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS model_feedback(id INTEGER PRIMARY KEY, alert_id INTEGER, recorded_at TEXT NOT NULL, analyst_decision TEXT NOT NULL, model_category TEXT NOT NULL, features_json TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS analysts(id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, clearance TEXT NOT NULL DEFAULT 'LEVEL-4 SEC-OPS', created_at TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1);
      CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, analyst_id INTEGER NOT NULL REFERENCES analysts(id), created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT);
      CREATE TABLE IF NOT EXISTS audit_ledger(id INTEGER PRIMARY KEY, recorded_at TEXT NOT NULL, event_type TEXT NOT NULL, actor TEXT NOT NULL, details_json TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
      CREATE TRIGGER IF NOT EXISTS audit_ledger_no_update BEFORE UPDATE ON audit_ledger BEGIN SELECT RAISE(ABORT,'audit ledger is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS audit_ledger_no_delete BEFORE DELETE ON audit_ledger BEGIN SELECT RAISE(ABORT,'audit ledger is append-only'); END;
    """)
    con.commit()
    return con


def save_ports(payload):
    con = connect()
    captured = payload.get("capturedAt") or datetime.now(timezone.utc).isoformat()
    items = payload.get("ports", [])
    canonical = sorted((str(x.get("protocol", "")), str(x.get("address", "")), int(x.get("port", 0)), x.get("pid"), str(x.get("state", ""))) for x in items)
    fingerprint = hashlib.sha256(json.dumps(canonical, separators=(",", ":")).encode("utf-8")).hexdigest()
    previous = con.execute("SELECT fingerprint FROM port_snapshot_batches ORDER BY id DESC LIMIT 1").fetchone()
    if previous and previous["fingerprint"] == fingerprint:
        con.close()
        return {"database": str(DB_PATH), "saved": 0, "changed": False}
    con.execute("INSERT INTO port_snapshot_batches(captured_at,fingerprint,endpoint_count) VALUES(?,?,?)", (captured, fingerprint, len(items)))
    con.executemany("INSERT INTO port_snapshots(captured_at,protocol,local_address,port,process_id,state) VALUES(?,?,?,?,?,?)", [
        (captured, str(x.get("protocol", "")), str(x.get("address", "")), int(x.get("port", 0)), x.get("pid"), str(x.get("state", ""))) for x in items
    ])
    con.execute("DELETE FROM port_snapshots WHERE captured_at < datetime('now','-14 days')")
    con.execute("DELETE FROM port_snapshot_batches WHERE captured_at < datetime('now','-14 days')")
    con.commit()
    con.close()
    return {"database": str(DB_PATH), "saved": len(items), "changed": True}


def save_scan(payload):
    con = connect()
    con.execute("INSERT INTO scan_runs(scanned_at,score,status,details_json) VALUES(?,?,?,?)", (payload.get("scannedAt", datetime.now(timezone.utc).isoformat()), payload.get("score"), payload.get("status"), json.dumps(payload)))
    con.commit(); con.close()
    return {"stored": True, "database": str(DB_PATH)}


def status():
    con = connect()
    row = con.execute("SELECT * FROM model_training ORDER BY id DESC LIMIT 1").fetchone()
    counts = {table: con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in ("port_snapshot_batches", "port_snapshots", "scan_runs", "predictions", "response_audit", "live_flow_states", "events", "alerts", "containment_audit", "reports", "audit_ledger")}
    imported = con.execute("SELECT * FROM dataset_imports WHERE dataset_id='cicids2017'").fetchone()
    scan = con.execute("SELECT scanned_at,score,status,details_json FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()
    alerts = con.execute("SELECT id,created_at,category,confidence,risk_score,severity,mitre_id,response_status,recommendation FROM alerts WHERE response_status='PENDING_APPROVAL' ORDER BY id DESC LIMIT 5").fetchall()
    event_count = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    alert_count = con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    last_alert = con.execute("SELECT id,category,risk_score,severity,created_at FROM alerts ORDER BY id DESC LIMIT 1").fetchone()
    con.close()
    result = {"trained": MODEL_PATH.exists(), "liveTrained": LIVE_MODEL_PATH.exists(), "isolationForestTrained": IF_MODEL_PATH.exists() and LIVE_IF_MODEL_PATH.exists(), "database": str(DB_PATH), "counts": counts, "datasetImport": dict(imported) if imported else None, "eventCount": event_count, "alertCount": alert_count, "lastAlert": dict(last_alert) if last_alert else None, "training": None, "lastScan": dict(scan) if scan else None, "pendingAlerts": [dict(alert) for alert in alerts]}
    if row:
        result["training"] = {"trainedAt": row["trained_at"], "dataset": row["dataset"], "rowsUsed": row["rows_used"], "classes": json.loads(row["classes_json"]), "metrics": json.loads(row["metrics_json"])}
    return result


def inspect_dataset():
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Training archive not found: {DATASET_PATH}")
    with zipfile.ZipFile(DATASET_PATH) as archive:
        info = archive.getinfo(CSV_NAME)
        with archive.open(info) as raw:
            import io
            reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline=""))
            columns = next(reader)
    label = next((x.strip() for x in columns if x.strip().lower() in ("attack type", "label", "class", "attack")), columns[-1].strip())
    con = connect()
    imported = con.execute("SELECT dataset_name,table_name,row_count,imported_at,status FROM dataset_imports WHERE dataset_id='cicids2017'").fetchone()
    con.close()
    return {"archive": str(DATASET_PATH.relative_to(ROOT)), "csv": CSV_NAME, "compressedBytes": info.compress_size, "uncompressedBytes": info.file_size, "columns": len(columns), "targetColumn": label, "headers": [x.strip() for x in columns], "sqliteImport": dict(imported) if imported else None}


def import_dataset():
    """Stream the bundled Kaggle CSV into a typed SQLite table without extracting it to disk."""
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Training archive not found: {DATASET_PATH}")
    dataset_id = "cicids2017"
    table = "cicids2017_rows"
    staging = "cicids2017_rows_staging"
    con = connect()
    current = con.execute("SELECT * FROM dataset_imports WHERE dataset_id=?", (dataset_id,)).fetchone()
    if current and current["status"] == "READY" and current["source_archive"] == str(DATASET_PATH.relative_to(ROOT)) and current["table_name"] == table:
        exists = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        if exists:
            con.close()
            return {"imported": False, "alreadyImported": True, "rows": current["row_count"], "table": table, "database": str(DB_PATH), "message": "CICIDS2017 is already stored in SQLite; existing rows were kept."}
    con.execute("INSERT INTO dataset_imports(dataset_id,dataset_name,source_archive,source_csv,table_name,label_column,feature_columns_json,row_count,status,details) VALUES(?,?,?,?,?,?,?,0,'IMPORTING','Streaming CSV rows from ZIP into a staging table') ON CONFLICT(dataset_id) DO UPDATE SET status='IMPORTING',row_count=0,details=excluded.details", (dataset_id,"CICIDS2017",str(DATASET_PATH.relative_to(ROOT)),CSV_NAME,table,"", "[]"))
    con.commit()
    try:
        with zipfile.ZipFile(DATASET_PATH) as archive:
            info = archive.getinfo(CSV_NAME)
            with archive.open(info) as raw:
                import io
                reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline=""))
                headers = next(reader)
                normalized = [name.strip() for name in headers]
                label_index = next((i for i,name in enumerate(normalized) if name.lower() in ("attack type","label","class","attack")), None)
                if label_index is None: raise ValueError("Could not locate the attack-label column in the dataset CSV.")
                features = [name for i,name in enumerate(normalized) if i != label_index]
                feature_indices = [i for i in range(len(normalized)) if i != label_index]
                columns = ",".join(f'"f_{i:03d}" REAL' for i in range(len(features)))
                con.execute(f'DROP INDEX IF EXISTS "idx_{staging}_label"')
                con.execute(f'DROP TABLE IF EXISTS "{staging}"')
                con.execute(f'CREATE TABLE "{staging}" (record_id INTEGER PRIMARY KEY, attack_type TEXT NOT NULL, {columns})')
                placeholders = ",".join("?" for _ in range(len(features)+1))
                insert_sql = f'INSERT INTO "{staging}" (attack_type,{",".join(f"f_{i:03d}" for i in range(len(features)))}) VALUES({placeholders})'
                batch = []; imported_rows = 0
                for row in reader:
                    if len(row) != len(headers): continue
                    label_value = row[label_index].strip()
                    if not label_value: continue
                    values=[]
                    for index in feature_indices:
                        try:
                            number=float(row[index].strip())
                            values.append(number if math.isfinite(number) else None)
                        except (ValueError,TypeError): values.append(None)
                    batch.append((label_value,*values))
                    if len(batch) >= 5000:
                        con.executemany(insert_sql,batch); imported_rows += len(batch); batch.clear(); con.commit()
                        if imported_rows % 100000 == 0:
                            con.execute("UPDATE dataset_imports SET row_count=?,details=? WHERE dataset_id=?",(imported_rows,"Import is in progress; rows are committed to the staging table.",dataset_id)); con.commit()
                if batch:
                    con.executemany(insert_sql,batch); imported_rows += len(batch); con.commit()
        con.execute(f'CREATE INDEX IF NOT EXISTS "idx_{staging}_label" ON "{staging}"(attack_type)')
        con.commit()
        con.execute("BEGIN IMMEDIATE")
        con.execute('DROP TABLE IF EXISTS "cicids2017_rows_previous"')
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            con.execute(f'ALTER TABLE "{table}" RENAME TO "cicids2017_rows_previous"')
        con.execute(f'ALTER TABLE "{staging}" RENAME TO "{table}"')
        imported_at=datetime.now(timezone.utc).isoformat()
        con.execute("UPDATE dataset_imports SET label_column=?,feature_columns_json=?,row_count=?,imported_at=?,status='READY',details=? WHERE dataset_id=?",("Attack Type",json.dumps(features),imported_rows,imported_at,"All cleaned CSV rows are stored in the typed SQLite feature table.",dataset_id))
        con.commit()
        return {"imported": True,"rows": imported_rows,"features":len(features),"labelColumn":"Attack Type","table":table,"database":str(DB_PATH),"importedAt":imported_at,"compressedBytes":DATASET_PATH.stat().st_size,"csvBytes":info.file_size,"message":f"Stored {imported_rows:,} CICIDS2017 rows in SQLite table {table}."}
    except Exception as exc:
        con.rollback()
        con.execute("UPDATE dataset_imports SET status='FAILED',details=? WHERE dataset_id=?",(str(exc)[:1000],dataset_id))
        con.commit()
        raise
    finally:
        con.close()


def append_audit(con, event_type, actor, details):
    previous = con.execute("SELECT entry_hash FROM audit_ledger ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = previous["entry_hash"] if previous else "0" * 64
    recorded_at = datetime.now(timezone.utc).isoformat()
    details_json = json.dumps(details, sort_keys=True, separators=(",", ":"), default=str)
    material = "|".join((recorded_at, event_type, actor, details_json, previous_hash))
    entry_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
    con.execute("INSERT INTO audit_ledger(recorded_at,event_type,actor,details_json,previous_hash,entry_hash) VALUES(?,?,?,?,?,?)", (recorded_at, event_type, actor, details_json, previous_hash, entry_hash))
    return entry_hash


def category_from_label(label):
    text = str(label or "").strip()
    lower = text.lower()
    if any(word in lower for word in ("normal", "benign", "no attack", "class 0")) or lower == "0": return "Normal Traffic"
    if "brute" in lower or "patator" in lower: return "Brute Force"
    if "scan" in lower: return "Port Scanning"
    if "ddos" in lower: return "DDoS"
    if "dos" in lower or "denial" in lower: return "DoS"
    if "web" in lower or "sql" in lower or "xss" in lower: return "Web Attacks"
    if "bot" in lower: return "Bots"
    if "infil" in lower: return "Infiltration"
    if "anomal" in lower: return "Anomalous Traffic"
    return text or "Unknown"


def class_severity(category):
    return {"Normal Traffic": 0, "Port Scanning": 65, "Brute Force": 75, "Web Attacks": 78, "DoS": 82, "DDoS": 88, "Bots": 84, "Infiltration": 90, "Anomalous Traffic": 72}.get(category, 55)


def classify_features(features, raw="", expected_label=None):
    normalized = {str(key).strip().lower(): value for key, value in (features or {}).items()}
    if not normalized:
        raw_lower = str(raw).lower()
        if "failed" in raw_lower and ("login" in raw_lower or "auth" in raw_lower): category = "Brute Force"
        elif "port scan" in raw_lower or "syn scan" in raw_lower: category = "Port Scanning"
        elif "ddos" in raw_lower: category = "DDoS"
        elif "dos" in raw_lower: category = "DoS"
        elif any(token in raw_lower for token in ("sql injection", "xss", "web attack")): category = "Web Attacks"
        elif "botnet" in raw_lower or "command and control" in raw_lower: category = "Bots"
        else: category = "Normal Traffic"
        return {"category": category, "modelLabel": "HEURISTIC", "confidence": 0.0, "anomalyScore": 0.0, "compatibilityState": "MINIMAL", "providedFeatures": 0, "totalFeatures": 0, "filledFeatures": 0}
    artifact = None
    if MODEL_PATH.is_file():
        with MODEL_PATH.open("rb") as f: artifact = pickle.load(f)
    if not artifact:
        category = category_from_label(expected_label) if expected_label else category_from_label(raw)
        state = "MINIMAL"
        return {"category": category, "confidence": 0.0, "anomalyScore": 0.0, "compatibilityState": state, "filledFeatures": 0, "providedFeatures": 0}

    names = artifact["features"]
    values = []
    provided = 0
    for index, name in enumerate(names):
        key = name.strip().lower()
        raw_value = normalized.get(key)
        if raw_value is not None:
            provided += 1
        else:
            raw_value = artifact.get("medians", [0] * len(names))[index]
        try:
            value = float(raw_value)
            values.append(value if math.isfinite(value) else float(artifact.get("medians", [0] * len(names))[index]))
        except (ValueError, TypeError):
            values.append(float(artifact.get("medians", [0] * len(names))[index]))

    state = "FULL" if provided == len(names) else "PARTIAL" if provided else "MINIMAL"
    live_names = LIVE_FEATURE_NAMES
    live_values = []
    live_provided = 0
    for index, name in enumerate(live_names):
        value = normalized.get(name.strip().lower())
        if value is not None: live_provided += 1
        else: value = 0.0
        try: live_values.append(float(value))
        except (ValueError, TypeError): live_values.append(0.0)

    model_artifact = artifact
    vector = values
    if state != "FULL" and live_provided == len(live_names) and LIVE_MODEL_PATH.is_file():
        with LIVE_MODEL_PATH.open("rb") as f: model_artifact = pickle.load(f)
        vector = live_values
    probabilities = model_artifact["model"].predict_proba([vector])[0]
    index = int(probabilities.argmax())
    label = str(model_artifact["model"].classes_[index])
    confidence = float(probabilities[index])
    category = category_from_label(label)

    anomaly_score = 0.0
    if state == "FULL" and IF_MODEL_PATH.is_file():
        with IF_MODEL_PATH.open("rb") as f: anomaly_artifact = pickle.load(f)
        anomaly_score = float(max(0.0, min(1.0, 0.5 - anomaly_artifact["model"].decision_function([values])[0])))
    elif live_provided == len(live_names) and LIVE_IF_MODEL_PATH.is_file():
        with LIVE_IF_MODEL_PATH.open("rb") as f: anomaly_artifact = pickle.load(f)
        anomaly_score = float(max(0.0, min(1.0, 0.5 - anomaly_artifact["model"].decision_function([live_values])[0])))

    if state == "MINIMAL" and raw:
        raw_lower = raw.lower()
        if "failed" in raw_lower and ("login" in raw_lower or "auth" in raw_lower): category = "Brute Force"
        elif "port scan" in raw_lower or "syn scan" in raw_lower: category = "Port Scanning"
        elif "ddos" in raw_lower: category = "DDoS"
        elif "dos" in raw_lower: category = "DoS"
        elif any(token in raw_lower for token in ("sql injection", "xss", "web attack")): category = "Web Attacks"
        elif "botnet" in raw_lower or "command and control" in raw_lower: category = "Bots"

    if anomaly_score >= 0.65 and category == "Normal Traffic": category = "Anomalous Traffic"
    return {"category": category, "modelLabel": label, "confidence": confidence, "anomalyScore": anomaly_score, "compatibilityState": state, "providedFeatures": provided, "totalFeatures": len(names), "filledFeatures": len(names) - provided}


def asset_multiplier(con, target):
    row = con.execute("SELECT value_json FROM system_settings WHERE setting_key='asset_criticality'").fetchone()
    if row and target:
        try:
            assets = json.loads(row["value_json"])
            return float(max(1.0, min(1.5, assets.get(target, 1.0))))
        except (ValueError, TypeError, AttributeError): pass
    return 1.0


def risk_result(con, category, confidence, anomaly_score, heuristic_score, target):
    base = class_severity(category)
    multiplier = asset_multiplier(con, target)
    ml_confidence = max(float(confidence), float(anomaly_score)) * 100
    weights = setting_value(con, "risk_weights", RISK_WEIGHTS)
    raw = (float(weights.get("severity", .30)) * base + float(weights.get("heuristic", .40)) * max(0, min(100, float(heuristic_score))) + float(weights.get("ml_confidence", .30)) * ml_confidence) * multiplier
    risk = max(0, min(100, round(raw)))
    severity = "CRITICAL" if risk >= 80 else "HIGH" if risk >= 60 else "MEDIUM" if risk >= 35 else "LOW"
    mitre = MITRE_MAP.get(category, ("T0000", "Unmapped", "Unknown"))
    return {"riskScore": risk, "severity": severity, "assetMultiplier": multiplier, "mitreId": mitre[0], "mitreName": mitre[1], "tactic": mitre[2]}


def setting_value(con, key, default):
    row = con.execute("SELECT value_json FROM system_settings WHERE setting_key=?", (key,)).fetchone()
    if not row: return default
    try: return json.loads(row["value_json"])
    except (ValueError, TypeError): return default


def persist_event(payload, con=None):
    own_connection = con is None
    con = con or connect()
    features = payload.get("features") if isinstance(payload.get("features"), dict) else {}
    classification = payload.get("_classification") or classify_features(features, str(payload.get("raw", "")), payload.get("expectedLabel"))
    category = classification["category"]
    attack = bool(payload.get("alertEligible", category != "Normal Traffic"))
    heuristic_score = float(payload.get("heuristicScore", 65 if attack else 0))
    target = str(payload.get("targetAddress") or payload.get("remoteAddress") or "")
    risk = risk_result(con, category, classification["confidence"], classification["anomalyScore"], heuristic_score, target)
    event_key = str(payload.get("eventKey") or f"evt-{uuid.uuid4().hex}")
    observed_at = str(payload.get("observedAt") or datetime.now(timezone.utc).isoformat())
    source = str(payload.get("source") or "LOCAL_INGEST")[:80]
    event_type = str(payload.get("eventType") or "network_flow")[:80]
    event_payload = {**payload, "classification": classification, "risk": risk}
    existing_event = con.execute("SELECT id FROM events WHERE event_key=?", (event_key,)).fetchone()
    con.execute("""INSERT INTO events(event_key,observed_at,source,event_type,source_address,target_address,protocol,destination_port,payload_json)
      VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(event_key) DO UPDATE SET observed_at=excluded.observed_at,payload_json=excluded.payload_json""",
      (event_key, observed_at, source, event_type, payload.get("sourceAddress") or payload.get("localAddress"), target, payload.get("protocol"), payload.get("destinationPort"), json.dumps(event_payload, default=str)))
    event_id = con.execute("SELECT id FROM events WHERE event_key=?", (event_key,)).fetchone()["id"]
    alert_id = None
    if attack:
        alert_key = f"alert:{event_key}"
        previous_alert = con.execute("SELECT id FROM alerts WHERE alert_key=?", (alert_key,)).fetchone()
        recommendation = f"Investigate {category}; verify the source and target telemetry before containment."
        con.execute("""INSERT INTO alerts(alert_key,event_id,created_at,category,confidence,anomaly_score,risk_score,severity,mitre_id,mitre_name,tactic,compatibility_state,asset_multiplier,response_status,recommendation)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'PENDING_APPROVAL',?) ON CONFLICT(alert_key) DO UPDATE SET confidence=excluded.confidence,anomaly_score=excluded.anomaly_score,risk_score=excluded.risk_score,severity=excluded.severity,compatibility_state=excluded.compatibility_state""",
          (alert_key,event_id,observed_at,category,classification["confidence"],classification["anomalyScore"],risk["riskScore"],risk["severity"],risk["mitreId"],risk["mitreName"],risk["tactic"],classification["compatibilityState"],risk["assetMultiplier"],recommendation))
        alert_id = con.execute("SELECT id FROM alerts WHERE alert_key=?", (alert_key,)).fetchone()["id"]
        if not previous_alert:
            append_audit(con, "ALERT_CREATED", "DETECTION_ENGINE", {"alertId": alert_id, "eventId": event_id, "category": category, "riskScore": risk["riskScore"]})
    else:
        old_alert = con.execute("SELECT id,response_status FROM alerts WHERE alert_key=?", (f"alert:{event_key}",)).fetchone()
        if old_alert and old_alert["response_status"] == "PENDING_APPROVAL":
            con.execute("UPDATE alerts SET response_status='RECLASSIFIED' WHERE id=?", (old_alert["id"],))
            append_audit(con, "ALERT_RECLASSIFIED", "DETECTION_ENGINE", {"alertId": old_alert["id"], "reason": "Flow no longer matched an attack class or anomaly threshold."})
    if not existing_event:
        append_audit(con, "EVENT_INGESTED", source, {"eventId": event_id, "eventKey": event_key, "compatibilityState": classification["compatibilityState"]})
    if own_connection:
        con.commit(); con.close()
    return {"eventId": event_id, "alertId": alert_id, "eventKey": event_key, "category": category, "isThreat": attack, **classification, **risk, "responseStatus": "PENDING_APPROVAL" if attack else "NO_ALERT"}


def ingest(payload):
    if "alertEligible" not in payload:
        con = connect()
        classification = classify_features(payload.get("features", {}), str(payload.get("raw", "")), payload.get("expectedLabel"))
        threshold = float(setting_value(con, "model_threshold", 0.80))
        rule_match = classification.get("modelLabel") == "HEURISTIC" and classification["category"] not in ("Normal Traffic", "Unknown")
        payload = {**payload, "_classification": classification, "alertEligible": classification["category"] != "Normal Traffic" and (classification["confidence"] >= threshold or classification["anomalyScore"] >= 0.65 or rule_match)}
        con.close()
    con = connect()
    result = persist_event(payload, con)
    con.commit(); con.close()
    return {**result, "database": str(DB_PATH)}


def simulate(payload):
    sample_file = ROOT / "data" / "models" / "cicids2017_samples.json"
    if not sample_file.is_file():
        raise RuntimeError("Train the multiclass CICIDS2017 model before using the attack simulator.")
    sample_data = json.loads(sample_file.read_text(encoding="utf-8"))
    requested = category_from_label(payload.get("scenario", "Port Scanning"))
    selected = next((label for label in sample_data["samples"] if category_from_label(label) == requested), None)
    if not selected:
        raise ValueError(f"No training sample is available for scenario {requested}.")
    feature_names = sample_data["features"]
    feature_values = sample_data["samples"][selected]
    features = {name: value for name, value in zip(feature_names, feature_values)}
    event = {
        "eventKey": f"sim-{uuid.uuid4().hex}",
        "source": "ATTACK_SIMULATOR",
        "eventType": "simulated_network_flow",
        "sourceAddress": "192.0.2.25",
        "targetAddress": "192.0.2.10",
        "destinationPort": int(features.get("Destination Port", 0)),
        "protocol": "TCP",
        "features": features,
        "expectedLabel": selected,
        "heuristicScore": 75,
    }
    result = ingest(event)
    return {**result, "expectedLabel": selected, "simulated": True, "message": "A CICIDS dataset record was replayed through the actual detection pipeline; no packets were sent."}


def list_records(kind):
    con = connect()
    if kind == "alerts":
        rows = con.execute("""SELECT a.id,a.alert_key,a.created_at,a.category,a.confidence,a.anomaly_score,a.risk_score,a.severity,a.mitre_id,a.mitre_name,a.tactic,a.compatibility_state,a.asset_multiplier,a.response_status,a.recommendation,e.source,e.event_type,e.source_address,e.target_address,e.protocol,e.destination_port,e.payload_json
          FROM alerts a JOIN events e ON e.id=a.event_id ORDER BY a.id DESC LIMIT 250""").fetchall()
    else:
        rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 500").fetchall()
    con.close()
    result = []
    for row in rows:
        item = dict(row)
        if "payload_json" in item:
            try: item["payload"] = json.loads(item.pop("payload_json"))
            except Exception: item.pop("payload_json", None)
        result.append(item)
    return {"records": result}


def respond(payload):
    alert_id = int(payload.get("alertId", 0))
    decision = str(payload.get("decision", "")).upper()
    if decision not in ("APPROVE", "REJECT", "MODIFY"):
        raise ValueError("Decision must be APPROVE, REJECT, or MODIFY.")
    actor = str(payload.get("analyst", "Local Analyst"))[:100]
    con = connect()
    alert = con.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not alert:
        con.close(); raise ValueError("Alert not found.")
    execution = str(payload.get("execution", "SIMULATED_ONLY"))
    expected_status = "BLOCKING" if decision == "APPROVE" and execution == "WINDOWS_FIREWALL_BLOCKED" else "PENDING_APPROVAL"
    if alert["response_status"] != expected_status:
        con.close(); raise ValueError("Alert is no longer pending analyst approval.")
    new_status = "BLOCKED_FIREWALL" if decision == "APPROVE" and execution == "WINDOWS_FIREWALL_BLOCKED" else "APPROVED_SIMULATED" if decision == "APPROVE" else "REJECTED" if decision == "REJECT" else "MODIFIED_PENDING_APPROVAL"
    details = {"recommendation": alert["recommendation"], "execution": execution if decision == "APPROVE" else "NOT_EXECUTED", "analystNote": str(payload.get("note", ""))[:500]}
    if new_status == "BLOCKED_FIREWALL": details["firewall"] = payload.get("firewall", {})
    con.execute("UPDATE alerts SET response_status=? WHERE id=?", (new_status, alert_id))
    con.execute("INSERT INTO containment_audit(alert_id,recorded_at,analyst,action,previous_status,new_status,details_json) VALUES(?,?,?,?,?,?,?)", (alert_id, datetime.now(timezone.utc).isoformat(), actor, decision, alert["response_status"], new_status, json.dumps(details)))
    con.execute("INSERT INTO model_feedback(alert_id,recorded_at,analyst_decision,model_category,features_json) SELECT ?,?,?,a.category,e.payload_json FROM alerts a JOIN events e ON e.id=a.event_id WHERE a.id=?", (alert_id, datetime.now(timezone.utc).isoformat(), decision, alert_id))
    append_audit(con, "ANALYST_RESPONSE", actor, {"alertId": alert_id, "decision": decision, "status": new_status, "execution": details["execution"], "firewall": details.get("firewall")})
    con.commit(); con.close()
    return {"alertId": alert_id, "status": new_status, "simulated": decision == "APPROVE" and new_status == "APPROVED_SIMULATED", "message": f"Analyst-approved Windows Firewall rule {payload.get('firewall', {}).get('ruleName')} now blocks outbound TCP to {payload.get('firewall', {}).get('remoteAddress')}:{payload.get('firewall', {}).get('remotePort')}." if new_status == "BLOCKED_FIREWALL" else "Simulated response approved and audit recorded; no host or firewall state was changed." if decision == "APPROVE" else f"Analyst decision recorded: {new_status}."}


def response_target(payload):
    alert_id = int(payload.get("alertId", 0))
    con = connect()
    row = con.execute("""SELECT a.response_status,e.source,e.event_type,e.protocol,e.source_address,e.destination_port,e.payload_json
      FROM alerts a JOIN events e ON e.id=a.event_id WHERE a.id=?""", (alert_id,)).fetchone()
    con.close()
    if not row: raise ValueError("Alert not found.")
    if row["response_status"] != "PENDING_APPROVAL": raise ValueError("Alert is no longer pending analyst approval.")
    if row["source"] != "WINDOWS_CONNECTION_TABLE" or row["event_type"] != "live_tcp_flow":
        return {"alertId": alert_id, "liveWindowsFlow": False, "source": row["source"]}
    try: event = json.loads(row["payload_json"] or "{}")
    except (ValueError, TypeError): event = {}
    telemetry = event.get("telemetry") if isinstance(event.get("telemetry"), dict) else {}
    address = str(row["source_address"] or event.get("sourceAddress") or "").split("%")[0]
    try: ipaddress.ip_address(address)
    except ValueError: raise ValueError("Live alert has no valid remote IP address; firewall block was not attempted.")
    try: port = int(telemetry.get("remotePort") or row["destination_port"] or 0)
    except (TypeError, ValueError): port = 0
    if row["protocol"] != "TCP" or not 1 <= port <= 65535:
        raise ValueError("Live alert does not contain a valid TCP remote port; firewall block was not attempted.")
    return {"alertId": alert_id, "liveWindowsFlow": True, "protocol": "TCP", "remoteAddress": address, "remotePort": port, "processId": telemetry.get("pid")}


def claim_firewall_block(payload):
    target = response_target(payload)
    if not target["liveWindowsFlow"]: raise ValueError("Only a live Windows TCP flow can create a host firewall block.")
    con = connect()
    cur = con.execute("UPDATE alerts SET response_status='BLOCKING' WHERE id=? AND response_status='PENDING_APPROVAL'", (target["alertId"],))
    if cur.rowcount != 1:
        con.close(); raise ValueError("Alert changed before the firewall action could start. Refresh and review it again.")
    append_audit(con, "FIREWALL_BLOCK_STARTED", str(payload.get("analyst", "Local Analyst")), {**target, "status": "BLOCKING"})
    con.commit(); con.close()
    return target


def release_firewall_block(payload):
    alert_id = int(payload.get("alertId", 0)); reason = str(payload.get("reason", "Firewall rule creation failed."))[:500]
    con = connect()
    cur = con.execute("UPDATE alerts SET response_status='PENDING_APPROVAL' WHERE id=? AND response_status='BLOCKING'", (alert_id,))
    if cur.rowcount:
        actor = str(payload.get("analyst", "Local Analyst"))[:100]
        con.execute("INSERT INTO containment_audit(alert_id,recorded_at,analyst,action,previous_status,new_status,details_json) VALUES(?,?,?,?,?,?,?)", (alert_id, datetime.now(timezone.utc).isoformat(), actor, "BLOCK_FAILED", "BLOCKING", "PENDING_APPROVAL", json.dumps({"reason": reason})))
        append_audit(con, "FIREWALL_BLOCK_FAILED", actor, {"alertId": alert_id, "reason": reason})
    con.commit(); con.close()
    return {"released": bool(cur.rowcount)}


def firewall_rule_target(payload):
    alert_id = int(payload.get("alertId", 0)); con = connect()
    row = con.execute("SELECT response_status FROM alerts WHERE id=?", (alert_id,)).fetchone()
    audit = con.execute("SELECT details_json FROM containment_audit WHERE alert_id=? AND new_status='BLOCKED_FIREWALL' ORDER BY id DESC LIMIT 1", (alert_id,)).fetchone()
    con.close()
    if not row or row["response_status"] != "BLOCKED_FIREWALL" or not audit:
        raise ValueError("No active AI SOC firewall block was found for this alert.")
    try: firewall = json.loads(audit["details_json"]).get("firewall", {})
    except (ValueError, TypeError): firewall = {}
    if not firewall.get("ruleName"): raise ValueError("The firewall rule name is missing from the audit record.")
    return {"alertId": alert_id, "firewall": firewall}


def record_firewall_unblock(payload):
    alert_id = int(payload.get("alertId", 0)); actor = str(payload.get("analyst", "Local Analyst"))[:100]
    firewall = payload.get("firewall", {})
    con = connect()
    row = con.execute("SELECT response_status FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row or row["response_status"] != "BLOCKED_FIREWALL":
        con.close(); raise ValueError("Alert does not have an active firewall-blocked status.")
    con.execute("UPDATE alerts SET response_status='BLOCK_REMOVED' WHERE id=?", (alert_id,))
    details = {"firewall": firewall, "execution": "WINDOWS_FIREWALL_RULE_REMOVED"}
    con.execute("INSERT INTO containment_audit(alert_id,recorded_at,analyst,action,previous_status,new_status,details_json) VALUES(?,?,?,?,?,?,?)", (alert_id, datetime.now(timezone.utc).isoformat(), actor, "UNBLOCK", row["response_status"], "BLOCK_REMOVED", json.dumps(details)))
    append_audit(con, "FIREWALL_BLOCK_REMOVED", actor, {"alertId": alert_id, **details})
    con.commit(); con.close()
    return {"alertId": alert_id, "status": "BLOCK_REMOVED", "message": f"Firewall block removed for {firewall.get('remoteAddress')}:{firewall.get('remotePort')}."}


def configure_setting(payload):
    key = str(payload.get("key", ""))
    if key not in ("asset_criticality", "risk_weights", "model_threshold", "connector_profiles"):
        raise ValueError("Unsupported system setting.")
    value = payload.get("value")
    if key == "asset_criticality":
        if not isinstance(value, dict): raise ValueError("Asset criticality must be an IP-to-multiplier map.")
        value = {str(k): max(1.0, min(1.5, float(v))) for k, v in value.items()}
    if key == "model_threshold": value = max(0.70, min(0.80, float(value)))
    if key == "risk_weights":
        if not isinstance(value, dict): raise ValueError("Risk weights must be an object.")
        value = {"severity": float(value.get("severity", 0.30)), "heuristic": float(value.get("heuristic", 0.40)), "ml_confidence": float(value.get("ml_confidence", 0.30))}
        if any(weight < 0 or weight > 1 for weight in value.values()) or not math.isclose(sum(value.values()), 1.0, abs_tol=0.001): raise ValueError("Risk weights must be between 0 and 1 and sum to 1.")
    con = connect()
    con.execute("INSERT INTO system_settings(setting_key,value_json,updated_at) VALUES(?,?,?) ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at", (key, json.dumps(value), datetime.now(timezone.utc).isoformat()))
    append_audit(con, "SETTING_UPDATED", str(payload.get("actor", "Local Analyst")), {"key": key, "value": value})
    con.commit(); con.close()
    return {"key": key, "value": value}


def get_settings():
    con = connect()
    values = {row["setting_key"]: json.loads(row["value_json"]) for row in con.execute("SELECT setting_key,value_json FROM system_settings")}
    con.close()
    return {"model_threshold": values.get("model_threshold", 0.80), "asset_criticality": values.get("asset_criticality", {}), "risk_weights": values.get("risk_weights", RISK_WEIGHTS), "database": str(DB_PATH)}


def record_report(payload):
    con = connect()
    alert_id = int(payload.get("alertId", 0))
    if not con.execute("SELECT id FROM alerts WHERE id=?", (alert_id,)).fetchone():
        con.close(); raise ValueError("A report must be linked to a stored alert.")
    filename = str(payload.get("filename", ""))
    created = datetime.now(timezone.utc).isoformat()
    con.execute("INSERT INTO reports(alert_id,filename,created_at,size_bytes) VALUES(?,?,?,?)", (alert_id, filename, created, int(payload.get("sizeBytes", 0))))
    append_audit(con, "REPORT_GENERATED", str(payload.get("actor", "Local Analyst")), {"alertId": alert_id, "filename": filename})
    con.commit(); con.close()
    return {"stored": True, "database": str(DB_PATH)}


def auth_status(payload):
    con = connect()
    analyst_count = con.execute("SELECT COUNT(*) FROM analysts WHERE is_active=1").fetchone()[0]
    token = str(payload.get("sessionToken", ""))
    session = None
    if token:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        session = con.execute("SELECT s.id AS session_id,a.id,a.username,a.clearance FROM sessions s JOIN analysts a ON a.id=s.analyst_id WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND a.is_active=1", (digest, now.isoformat())).fetchone()
        if session:
            expiry = (now + timedelta(days=30)).isoformat()
            con.execute("UPDATE sessions SET expires_at=? WHERE id=?", (expiry, session["session_id"]))
            con.commit()
            session = {"id": session["id"], "username": session["username"], "clearance": session["clearance"]}
    con.close()
    return {"configured": analyst_count > 0, "setupRequired": analyst_count == 0, "authenticated": bool(session), "analyst": session, "sessionHours": 720}


def auth_bootstrap(payload):
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    if len(username) < 3 or len(username) > 64 or not username.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Username must be 3–64 letters, numbers, underscores, or hyphens.")
    if len(password) < 12 or len(password) > 256:
        raise ValueError("Set a first-run password with at least 12 characters.")
    con = connect()
    if con.execute("SELECT COUNT(*) FROM analysts").fetchone()[0]:
        con.close(); raise ValueError("Local analyst setup has already been completed.")
    salt = secrets.token_bytes(32)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=64)
    cur = con.execute("INSERT INTO analysts(username,password_salt,password_hash,clearance,created_at) VALUES(?,?,?,?,?)", (username, salt.hex(), digest.hex(), "LEVEL-4 SEC-OPS", datetime.now(timezone.utc).isoformat()))
    append_audit(con, "ANALYST_BOOTSTRAPPED", username, {"analystId": cur.lastrowid, "clearance": "LEVEL-4 SEC-OPS"})
    con.commit(); con.close()
    return auth_login({"username": username, "password": password})


def auth_login(payload):
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    con = connect()
    analyst = con.execute("SELECT * FROM analysts WHERE username=? AND is_active=1", (username,)).fetchone()
    if not analyst:
        con.close(); raise ValueError("Invalid username or password.")
    expected = bytes.fromhex(analyst["password_hash"])
    provided = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(analyst["password_salt"]), n=16384, r=8, p=1, dklen=64)
    if not hmac.compare_digest(expected, provided):
        con.close(); raise ValueError("Invalid username or password.")
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(days=30)).isoformat()
    con.execute("INSERT INTO sessions(token_hash,analyst_id,created_at,expires_at) VALUES(?,?,?,?)", (hashlib.sha256(token.encode("utf-8")).hexdigest(), analyst["id"], now.isoformat(), expires))
    append_audit(con, "ANALYST_LOGIN", username, {"clearance": analyst["clearance"], "expiresAt": expires})
    con.commit(); con.close()
    return {"sessionToken": token, "expiresAt": expires, "analyst": {"id": analyst["id"], "username": username, "clearance": analyst["clearance"]}}


def auth_logout(payload):
    token = str(payload.get("sessionToken", ""))
    if not token: return {"loggedOut": True}
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    con = connect()
    row = con.execute("SELECT s.id,a.username FROM sessions s JOIN analysts a ON a.id=s.analyst_id WHERE s.token_hash=? AND s.revoked_at IS NULL", (digest,)).fetchone()
    if row:
        now = datetime.now(timezone.utc).isoformat()
        con.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (now, row["id"]))
        append_audit(con, "ANALYST_LOGOUT", row["username"], {})
    con.commit(); con.close()
    return {"loggedOut": True}


def train():
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import accuracy_score, classification_report
    from sklearn.model_selection import train_test_split
    import numpy as np

    con = connect()
    con.row_factory = None
    imported = con.execute("SELECT dataset_name,source_archive,source_csv,table_name,label_column,feature_columns_json,row_count,status FROM dataset_imports WHERE dataset_id='cicids2017'").fetchone()
    if not imported or imported[7] != "READY":
        con.close()
        raise RuntimeError("Import the CICIDS2017 dataset into SQLite from Dataset Manager before training.")
    _, source_archive, source_csv, table_name, label_col, features_json, stored_rows, _ = imported
    features = json.loads(features_json)
    if not features or not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table_name,)).fetchone():
        con.close(); raise RuntimeError("The SQLite CICIDS2017 dataset table is missing. Import the dataset again.")
    rng = random.Random(42)
    cap = 20000
    reservoirs = {}
    seen = {}
    feature_sql = ",".join(f'"f_{i:03d}"' for i in range(len(features)))
    cursor = con.execute(f'SELECT attack_type,{feature_sql} FROM "{table_name}"')
    for record in cursor:
        label = str(record[0] or "").strip()
        if not label: continue
        values = []
        for raw_value in record[1:]:
            try:
                value = float(raw_value)
                values.append(value if math.isfinite(value) else 0.0)
            except (ValueError, TypeError): values.append(0.0)
        seen[label] = seen.get(label, 0) + 1
        bucket = reservoirs.setdefault(label, [])
        if len(bucket) < cap:
            bucket.append(values)
        else:
            index = rng.randrange(seen[label])
            if index < cap: bucket[index] = values
    con.close()
    training_dataset = f"SQLite:{table_name} ({stored_rows} rows; source {source_archive}!{source_csv})"

    X, y = [], []
    for label, rows in reservoirs.items():
        X.extend(rows)
        y.extend([label] * len(rows))
    if len(X) < 20 or len(set(y)) < 2:
        raise ValueError(f"Not enough usable records/classes in dataset (rows={len(X)}, classes={len(set(y))})")
    counts = {label: len(rows) for label, rows in reservoirs.items()}
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    classifier = RandomForestClassifier(n_estimators=100, class_weight="balanced_subsample", random_state=42, n_jobs=2, min_samples_leaf=2)
    classifier.fit(X_train, y_train)
    predicted = classifier.predict(X_test)
    live_indices = [next((i for i, name in enumerate(features) if name.strip().lower() == selected.lower()), None) for selected in LIVE_FEATURE_NAMES]
    if any(index is None for index in live_indices):
        raise ValueError("Dataset does not contain the port and duration features required for live connection scoring")
    X_train_live = [[row[i] for i in live_indices] for row in X_train]
    X_test_live = [[row[i] for i in live_indices] for row in X_test]
    live_classifier = RandomForestClassifier(n_estimators=100, class_weight="balanced_subsample", random_state=42, n_jobs=2, min_samples_leaf=2)
    live_classifier.fit(X_train_live, y_train)
    live_predicted = live_classifier.predict(X_test_live)
    benign_label = next((label for label in set(y_train) if label.strip().lower() in ("benign", "normal traffic", "normal", "0")), None)
    if benign_label is None:
        raise ValueError("CICIDS dataset does not contain a recognizable benign class")
    benign_train_indices = [i for i, label in enumerate(y_train) if label == benign_label]
    full_isolation = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=2)
    full_isolation.fit([X_train[i] for i in benign_train_indices])
    live_isolation = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=2)
    live_isolation.fit([X_train_live[i] for i in benign_train_indices])
    full_anomaly = np.clip(0.5 - full_isolation.decision_function(X_test), 0.0, 1.0)
    live_anomaly = np.clip(0.5 - live_isolation.decision_function(X_test_live), 0.0, 1.0)
    attack_mask = np.array([label != benign_label for label in y_test])
    benign_mask = ~attack_mask
    anomaly_cutoff = 0.65
    metrics = {
        "holdoutAccuracy": round(float(accuracy_score(y_test, predicted)), 4),
        "holdoutRows": len(y_test),
        "report": classification_report(y_test, predicted, output_dict=True, zero_division=0),
        "liveFeatureNames": LIVE_FEATURE_NAMES,
        "liveHoldoutAccuracy": round(float(accuracy_score(y_test, live_predicted)), 4),
        "liveHoldoutRows": len(y_test),
        "classes": list(classifier.classes_),
        "isolationForest": {
            "threshold": anomaly_cutoff,
            "fullFeatureAttackRecall": round(float((full_anomaly[attack_mask] >= anomaly_cutoff).mean()), 4) if attack_mask.any() else None,
            "fullFeatureBenignFalsePositiveRate": round(float((full_anomaly[benign_mask] >= anomaly_cutoff).mean()), 4) if benign_mask.any() else None,
            "liveFeatureAttackRecall": round(float((live_anomaly[attack_mask] >= anomaly_cutoff).mean()), 4) if attack_mask.any() else None,
            "liveFeatureBenignFalsePositiveRate": round(float((live_anomaly[benign_mask] >= anomaly_cutoff).mean()), 4) if benign_mask.any() else None,
        },
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    medians = np.nan_to_num(np.nanmedian(np.asarray(X_train, dtype=np.float64), axis=0), nan=0.0, posinf=0.0, neginf=0.0).tolist()
    live_medians = [medians[index] for index in live_indices]
    with MODEL_PATH.open("wb") as f:
        pickle.dump({"model": classifier, "features": features, "medians": medians, "dataset": training_dataset, "classes": list(classifier.classes_), "labelColumn": label_col, "version": 2}, f)
    with LIVE_MODEL_PATH.open("wb") as f:
        pickle.dump({"model": live_classifier, "features": LIVE_FEATURE_NAMES, "medians": live_medians, "dataset": training_dataset, "classes": list(live_classifier.classes_), "version": 2}, f)
    with IF_MODEL_PATH.open("wb") as f:
        pickle.dump({"model": full_isolation, "features": features, "medians": medians, "dataset": training_dataset, "benignLabel": benign_label, "threshold": anomaly_cutoff, "version": 2}, f)
    with LIVE_IF_MODEL_PATH.open("wb") as f:
        pickle.dump({"model": live_isolation, "features": LIVE_FEATURE_NAMES, "medians": live_medians, "dataset": training_dataset, "benignLabel": benign_label, "threshold": anomaly_cutoff, "version": 2}, f)
    sim_samples = {label: rows[0] for label, rows in reservoirs.items() if rows}
    sample_path = ROOT / "data" / "models" / "cicids2017_samples.json"
    sample_path.write_text(json.dumps({"features": features, "samples": sim_samples, "labelColumn": label_col}, separators=(",", ":")), encoding="utf-8")
    trained = datetime.now(timezone.utc).isoformat()
    con = connect()
    con.execute("INSERT INTO model_training(trained_at,dataset,rows_used,classes_json,metrics_json,model_path) VALUES(?,?,?,?,?,?)", (trained, training_dataset, len(X), json.dumps(counts), json.dumps(metrics), str(MODEL_PATH.relative_to(ROOT))))
    con.commit(); con.close()
    return {"trained": True, "trainedAt": trained, "rowsUsed": len(X), "classes": counts, "metrics": {"holdoutAccuracy": metrics["holdoutAccuracy"], "holdoutRows": metrics["holdoutRows"], "liveHoldoutAccuracy": metrics["liveHoldoutAccuracy"], "liveHoldoutRows": metrics["liveHoldoutRows"], "liveFeatures": LIVE_FEATURE_NAMES, "isolationForest": metrics["isolationForest"]}, "model": str(MODEL_PATH), "liveModel": str(LIVE_MODEL_PATH), "isolationForest": str(IF_MODEL_PATH), "database": str(DB_PATH)}


def predict(payload):
    if not MODEL_PATH.is_file():
        raise RuntimeError("Train the CICIDS2017 model before requesting predictions.")
    with MODEL_PATH.open("rb") as f: artifact = pickle.load(f)
    supplied = payload.get("features", {})
    values = []
    for index, col in enumerate(artifact["features"]):
        raw = supplied.get(col, supplied.get(col.strip(), artifact.get("medians", [0] * len(artifact["features"]))[index]))
        try:
            value = float(raw); values.append(value if math.isfinite(value) else 0.0)
        except (ValueError, TypeError): values.append(0.0)
    probabilities = artifact["model"].predict_proba([values])[0]
    index = int(probabilities.argmax()); label = str(artifact["model"].classes_[index]); confidence = float(probabilities[index])
    category = category_from_label(label)
    anomaly_score = 0.0
    if IF_MODEL_PATH.is_file():
        with IF_MODEL_PATH.open("rb") as f: isolation = pickle.load(f)
        anomaly_score = float(max(0.0, min(1.0, 0.5 - isolation["model"].decision_function([values])[0])))
    con = connect(); threshold = float(setting_value(con, "model_threshold", 0.80))
    eligible = category != "Normal Traffic" and (confidence >= threshold or anomaly_score >= 0.65)
    provided_count = sum(1 for name in artifact["features"] if name in supplied or name.strip() in supplied)
    compatibility = "FULL" if provided_count == len(artifact["features"]) else "PARTIAL" if provided_count else "MINIMAL"
    detection = {"category": category, "modelLabel": label, "confidence": confidence, "anomalyScore": anomaly_score, "compatibilityState": compatibility, "providedFeatures": provided_count, "totalFeatures": len(artifact["features"]), "filledFeatures": len(artifact["features"]) - provided_count}
    event = persist_event({"eventKey": f"manual-prediction:{uuid.uuid4().hex}", "source": "MANUAL_FLOW_CLASSIFIER", "eventType": "manual_flow_prediction", "features": supplied, "alertEligible": eligible, "_classification": detection, "heuristicScore": 65 if category != "Normal Traffic" else 0}, con)
    recommendation = f"Investigate {category}; verify telemetry and use analyst-approved response controls." if eligible else "Continue monitoring"
    cur = con.execute("INSERT INTO predictions(predicted_at,predicted_label,confidence,is_attack,features_json,response_recommendation,analyst_status) VALUES(?,?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(), label, confidence, int(eligible), json.dumps(supplied), recommendation, "PENDING" if eligible else "NO_ACTION"))
    prediction_id = cur.lastrowid
    con.execute("INSERT INTO response_audit(recorded_at,prediction_id,action,analyst_status,notes) VALUES(?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(), prediction_id, recommendation, "PENDING" if eligible else "NO_ACTION", "Model finding is advisory. Response execution requires analyst approval."))
    con.commit(); con.close()
    return {"predictionId": prediction_id, "eventId": event["eventId"], "alertId": event["alertId"], "label": label, "category": category, "compatibilityState": compatibility, "providedFeatures": provided_count, "totalFeatures": len(artifact["features"]), "isAttack": eligible, "confidence": confidence, "anomalyScore": anomaly_score, "riskScore": event["riskScore"], "severity": event["severity"], "recommendation": recommendation, "analystApprovalRequired": eligible, "note": "The submitted CICIDS flow is classified, risk-scored, MITRE-enriched, and stored. Missing features use training medians; validate findings against live telemetry."}

def score_live_flows(payload):
    if not LIVE_MODEL_PATH.is_file() or not LIVE_IF_MODEL_PATH.is_file():
        raise RuntimeError("Train the live connection model in Dataset Manager first.")
    flows = payload.get("flows", [])[:5000]
    now = datetime.now(timezone.utc).isoformat()
    with LIVE_MODEL_PATH.open("rb") as f: live_artifact = pickle.load(f)
    with LIVE_IF_MODEL_PATH.open("rb") as f: isolation_artifact = pickle.load(f)
    matrix = [[float(flow.get("destinationPort", 0)), float(flow.get("durationSeconds", 0))] for flow in flows]
    probability_rows = live_artifact["model"].predict_proba(matrix) if matrix else []
    anomaly_rows = isolation_artifact["model"].decision_function(matrix) if matrix else []
    keys = [str(flow["key"]) for flow in flows]
    con = connect()
    if keys:
        marks = ",".join("?" for _ in keys)
        con.execute(f"UPDATE live_flow_states SET is_active=0,closed_at=? WHERE is_active=1 AND flow_key NOT IN ({marks})", [now, *keys])
    else:
        con.execute("UPDATE live_flow_states SET is_active=0,closed_at=? WHERE is_active=1", (now,))
    new_count = 0
    live_threshold = float(setting_value(con, "model_threshold", 0.80))
    for flow, probabilities, anomaly_decision in zip(flows, probability_rows, anomaly_rows):
        features = {"Destination Port": int(flow.get("destinationPort", 0)), "Flow Duration": float(flow.get("durationSeconds", 0))}
        class_index = int(probabilities.argmax())
        label = str(live_artifact["model"].classes_[class_index])
        confidence = float(probabilities[class_index])
        anomaly_score = float(max(0.0, min(1.0, 0.5 - anomaly_decision)))
        category = category_from_label(label)
        if anomaly_score >= 0.65 and category == "Normal Traffic": category = "Anomalous Traffic"
        detection = {"category": category, "modelLabel": label, "confidence": confidence, "anomalyScore": anomaly_score, "compatibilityState": "PARTIAL", "providedFeatures": 2, "totalFeatures": len(live_artifact["features"]), "filledFeatures": 0}
        model_attack_class = category != "Normal Traffic"
        loopback = False
        for address in (flow.get("localAddress", ""), flow.get("remoteAddress", "")):
            try:
                loopback = loopback or ipaddress.ip_address(str(address).split("%")[0]).is_loopback
            except ValueError:
                pass
        is_attack = not loopback and ((model_attack_class and confidence >= live_threshold) or anomaly_score >= 0.65)
        if loopback: rec = "Loopback traffic excluded from attack alerts"
        elif anomaly_score >= 0.65 and not model_attack_class: rec = "Isolation Forest anomaly; verify connection before response"
        elif is_attack: rec = f"Review {category} connection; follow analyst-approved simulated response workflow"
        elif model_attack_class: rec = f"Model class is below the {round(live_threshold * 100)}% review threshold; continue monitoring"
        else: rec = "Continue monitoring"
        key = str(flow["key"])
        prior = con.execute("SELECT * FROM live_flow_states WHERE flow_key=?", (key,)).fetchone()
        if not prior:
            new_count += 1
        persist_event({
            "eventKey": key, "observedAt": now, "source": "WINDOWS_CONNECTION_TABLE", "eventType": "live_tcp_flow",
            "sourceAddress": flow.get("remoteAddress"), "targetAddress": flow.get("localAddress"),
            "protocol": "TCP", "destinationPort": int(flow.get("destinationPort", 0)), "features": features,
            "alertEligible": is_attack,
            "_classification": detection,
            "heuristicScore": 25 if int(flow.get("destinationPort", 0)) in (80, 443) else 55 if is_attack else 10,
            "telemetry": {"localPort": flow.get("localPort"), "remotePort": flow.get("remotePort"), "pid": flow.get("pid"), "loopback": loopback},
        }, con)
        alert_row = con.execute("SELECT id,response_status FROM alerts WHERE alert_key=?", (f"alert:{key}",)).fetchone()
        prediction_id = None
        con.execute("""
          INSERT INTO live_flow_states(flow_key,first_seen_at,last_seen_at,closed_at,is_active,protocol,local_address,local_port,remote_address,remote_port,destination_port,flow_duration_seconds,process_id,predicted_label,confidence,is_attack,response_recommendation,prediction_id)
          VALUES(?,?,?,NULL,1,?,?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(flow_key) DO UPDATE SET last_seen_at=excluded.last_seen_at,closed_at=NULL,is_active=1,flow_duration_seconds=excluded.flow_duration_seconds,predicted_label=excluded.predicted_label,confidence=excluded.confidence,is_attack=excluded.is_attack,response_recommendation=excluded.response_recommendation,prediction_id=COALESCE(excluded.prediction_id,live_flow_states.prediction_id)
        """, (key, prior["first_seen_at"] if prior else now, now, str(flow.get("protocol", "TCP")), str(flow.get("localAddress", "")), int(flow.get("localPort", 0)), str(flow.get("remoteAddress", "")), int(flow.get("remotePort", 0)), int(flow.get("destinationPort", 0)), float(flow.get("durationSeconds", 0)), flow.get("pid"), category, confidence, int(is_attack), rec, prediction_id))
    con.execute("DELETE FROM live_flow_states WHERE COALESCE(closed_at,last_seen_at) < datetime('now','-14 days')")
    con.commit()
    rows = con.execute("""SELECT s.*,a.id AS alert_id,a.risk_score,a.severity,a.mitre_id,a.response_status AS analyst_status
      FROM live_flow_states s LEFT JOIN alerts a ON a.alert_key='alert:' || s.flow_key WHERE s.is_active=1 ORDER BY s.is_attack DESC,s.confidence DESC LIMIT 500""").fetchall()
    result_flows = [{"key": r["flow_key"], "protocol": r["protocol"], "localAddress": r["local_address"], "localPort": r["local_port"], "remoteAddress": r["remote_address"], "remotePort": r["remote_port"], "destinationPort": r["destination_port"], "durationSeconds": round(r["flow_duration_seconds"], 1), "pid": r["process_id"], "label": r["predicted_label"], "confidence": round(r["confidence"], 4), "isAttack": bool(r["is_attack"]), "isLoopback": (ipaddress.ip_address(r["local_address"].split("%")[0]).is_loopback or ipaddress.ip_address(r["remote_address"].split("%")[0]).is_loopback), "riskScore": r["risk_score"], "severity": r["severity"], "mitreId": r["mitre_id"], "recommendation": r["response_recommendation"], "alertId": r["alert_id"], "analystStatus": r["analyst_status"] or "NO_ACTION"} for r in rows]
    con.close()
    alerts = [flow for flow in result_flows if flow["isAttack"]]
    return {"capturedAt": now, "checkedCount": len(flows), "activeCount": len(result_flows), "newConnections": new_count, "alertCount": len(alerts), "flows": result_flows, "database": str(DB_PATH), "scope": "Established TCP connection metadata scored by Random Forest and Isolation Forest; no packet payload is captured."}


def record_live_response(payload):
    key = str(payload.get("flowKey", ""))
    decision = str(payload.get("decision", "")).lower()
    if decision not in ("approve", "dismiss"):
        raise ValueError("Decision must be approve or dismiss.")
    con = connect()
    alert = con.execute("SELECT id FROM alerts WHERE alert_key=? AND response_status='PENDING_APPROVAL'", (f"alert:{key}",)).fetchone()
    con.close()
    if not alert:
        raise ValueError("This flow has no pending threat recommendation.")
    return respond({"alertId": alert["id"], "decision": "APPROVE" if decision == "approve" else "REJECT", "analyst": payload.get("analyst", "Local Analyst"), "note": "Action submitted from the live traffic view."})


def live_response_id(payload):
    key = str(payload.get("flowKey", ""))
    con = connect()
    alert = con.execute("SELECT id FROM alerts WHERE alert_key=? AND response_status='PENDING_APPROVAL'", (f"alert:{key}",)).fetchone()
    con.close()
    if not alert: raise ValueError("This flow has no pending threat recommendation.")
    return {"alertId": alert["id"]}


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    payload = json.load(sys.stdin) if not sys.stdin.isatty() else {}
    if action == "init":
        connect().close(); result = {"database": str(DB_PATH)}
    elif action == "ports": result = save_ports(payload)
    elif action == "scan": result = save_scan(payload)
    elif action == "status": result = status()
    elif action == "inspect": result = inspect_dataset()
    elif action == "import-dataset": result = import_dataset()
    elif action == "train": result = train()
    elif action == "predict": result = predict(payload)
    elif action == "live-flows": result = score_live_flows(payload)
    elif action == "live-response": result = record_live_response(payload)
    elif action == "live-response-id": result = live_response_id(payload)
    elif action == "ingest": result = ingest(payload)
    elif action == "simulate": result = simulate(payload)
    elif action == "alerts": result = list_records("alerts")
    elif action == "events": result = list_records("events")
    elif action == "respond": result = respond(payload)
    elif action == "response-target": result = response_target(payload)
    elif action == "claim-firewall-block": result = claim_firewall_block(payload)
    elif action == "release-firewall-block": result = release_firewall_block(payload)
    elif action == "firewall-rule-target": result = firewall_rule_target(payload)
    elif action == "record-firewall-unblock": result = record_firewall_unblock(payload)
    elif action == "setting": result = configure_setting(payload)
    elif action == "settings": result = get_settings()
    elif action == "report": result = record_report(payload)
    elif action == "auth-status": result = auth_status(payload)
    elif action == "auth-bootstrap": result = auth_bootstrap(payload)
    elif action == "auth-login": result = auth_login(payload)
    elif action == "auth-logout": result = auth_logout(payload)
    else: raise ValueError("Unknown action")
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    try: main()
    except Exception as error:
        print(json.dumps({"error": str(error)}))
        sys.exit(1)
