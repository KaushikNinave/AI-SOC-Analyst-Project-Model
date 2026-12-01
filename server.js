const http = require("http");
const fs = require("fs");
const path = require("path");
const { isIP } = require("net");
const { execFile, spawn } = require("child_process");
const { promisify } = require("util");
const { scanProject } = require("./scanner");
const execFileAsync = promisify(execFile);

const PORT = Number(process.env.PORT || 5173);
const HOST = "127.0.0.1";
const API_KEY = process.env.OPENAI_API_KEY;
const MODEL = process.env.OPENAI_MODEL || "gpt-5-mini";
const ROOT = __dirname;
const REPORT_DIR = path.join(ROOT, "reports");
const PYTHON = process.env.PYTHON || "python";
const ML_SCRIPT = path.join(ROOT, "ml_store.py");
const DATASET_PATH = path.join(ROOT, "data", "datasets", "cicids2017", "archive (1).zip");
const MAX_BODY_BYTES = 1_000_000;
const PUBLIC_FILES = new Set(["/", "/index.html", "/app.js", "/styles.css"]);
const REPORT_FILENAME_PATTERN = /^Incident_Report_INC-[A-Z0-9-]+_[0-9TZ]+\.pdf$/;
const SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg"
};

function sendJson(res, status, data) {
  res.writeHead(status, { ...SECURITY_HEADERS, "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

async function createWindowsFirewallBlock(target, alertId) {
  const remoteAddress = String(target.remoteAddress || "").split("%")[0];
  const remotePort = Number(target.remotePort);
  const version = isIP(remoteAddress);
  if (!version || !Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535 || target.protocol !== "TCP") {
    throw new Error("The alert does not contain a valid remote TCP endpoint; no firewall rule was created.");
  }
  if (remoteAddress === "::" || remoteAddress === "::1" || (version === 4 && (remoteAddress.startsWith("127.") || remoteAddress === "0.0.0.0")) || (version === 6 && remoteAddress.toLowerCase().startsWith("ff"))) {
    throw new Error("Loopback, unspecified, and multicast addresses cannot be blocked from an SOC alert.");
  }
  const ruleName = `AISOC_Alert_${Number(alertId)}_OutboundBlock`;
  const displayName = `AI SOC alert ${Number(alertId)} outbound block`;
  const script = "$ErrorActionPreference='Stop';" +
    ` $address='${remoteAddress}'; $port=${remotePort}; $ruleName='${ruleName}'; $displayName='${displayName}';` +
    " $existing=Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue;" +
    " if($existing){ $af=$existing | Get-NetFirewallAddressFilter; $pf=$existing | Get-NetFirewallPortFilter;" +
    " if($existing.Direction -ne 'Outbound' -or $existing.Action -ne 'Block' -or $existing.Enabled -eq 'False' -or @($af.RemoteAddress) -notcontains $address -or @($pf.RemotePort) -notcontains $port.ToString()){ throw 'An existing rule with this internal name does not match the approved endpoint.' };" +
    " $null=Enable-NetFirewallRule -InputObject $existing } else {" +
    " $null=New-NetFirewallRule -Name $ruleName -DisplayName $displayName -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $address -RemotePort $port -Profile Any -Description 'Analyst-approved AI SOC live-flow block'; }" +
    " [pscustomobject]@{ruleName=$ruleName;displayName=$displayName;remoteAddress=$address;remotePort=$port;protocol='TCP';direction='Outbound';action='Block'} | ConvertTo-Json -Compress";
  try {
    const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, maxBuffer: 256 * 1024, timeout: 20000 });
    return JSON.parse(stdout.trim());
  } catch (error) {
    const message = /access is denied|unauthorized|administrator|elevation/i.test(error.message)
      ? "Windows denied firewall access. Start the dashboard with start-dashboard-admin.ps1, then approve the alert again."
      : `Windows Firewall block failed: ${error.message}`;
    const failure = new Error(message);
    failure.statusCode = /access is denied|unauthorized|administrator|elevation/i.test(error.message) ? 403 : 500;
    throw failure;
  }
}

async function removeWindowsFirewallBlock(firewall) {
  const ruleName = String(firewall?.ruleName || "");
  if (!/^AISOC_Alert_\d+_OutboundBlock$/.test(ruleName)) throw new Error("The audited firewall rule name is invalid.");
  const script = "$ErrorActionPreference='Stop';" +
    ` $rule=Get-NetFirewallRule -Name '${ruleName}' -ErrorAction SilentlyContinue;` +
    " if($rule){ $null=Remove-NetFirewallRule -InputObject $rule; $removed=$true } else { $removed=$false };" +
    ` [pscustomobject]@{ruleName='${ruleName}';removed=$removed} | ConvertTo-Json -Compress`;
  try {
    const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, maxBuffer: 256 * 1024, timeout: 20000 });
    return JSON.parse(stdout.trim());
  } catch (error) {
    if (/access is denied|unauthorized|administrator|elevation/i.test(error.message)) {
      const denied = new Error("Windows denied firewall access. Start the dashboard with start-dashboard-admin.ps1 to remove this rule.");
      denied.statusCode = 403;
      throw denied;
    }
    throw new Error(`Could not remove the Windows Firewall rule: ${error.message}`);
  }
}

async function handleAlertResponse(payload, analyst) {
  const alertId = Number(payload.alertId);
  const decision = String(payload.decision || "").toUpperCase();
  if (decision !== "APPROVE") return runPython("respond", { ...payload, alertId, decision, analyst });
  const target = await runPython("response-target", { alertId });
  if (!target.liveWindowsFlow) return runPython("respond", { ...payload, alertId, decision, analyst });
  const claimed = await runPython("claim-firewall-block", { alertId, analyst });
  let firewall;
  try {
    firewall = await createWindowsFirewallBlock(claimed, alertId);
    return await runPython("respond", { alertId, decision, analyst, execution: "WINDOWS_FIREWALL_BLOCKED", firewall });
  } catch (error) {
    if (firewall) {
      try { await removeWindowsFirewallBlock(firewall); }
      catch (removeError) { throw new Error(`${error.message} The rule ${firewall.ruleName} may still be active; check the Response Center.`); }
    }
    await runPython("release-firewall-block", { alertId, analyst, reason: error.message }).catch(() => {});
    throw error;
  }
}

function readSessionCookie(req) {
  const cookie = String(req.headers.cookie || "").split(";").map((part) => part.trim()).find((part) => part.startsWith("soc_session="));
  return cookie ? decodeURIComponent(cookie.slice("soc_session=".length)) : "";
}

function setSessionCookie(res, token) {
  res.setHeader("Set-Cookie", `soc_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000`);
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", "soc_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body is too large."));
      }
    });
    req.on("end", () => resolve(body));
    req.on("error", reject);
  });
}

function runPython(action, payload = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON, [ML_SCRIPT, action], { cwd: ROOT, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", (part) => { stdout += part; });
    child.stderr.on("data", (part) => { stderr += part; });
    child.on("error", reject);
    child.on("close", (code) => {
      let result;
      try { result = JSON.parse(stdout); } catch { return reject(new Error(stderr || "The Python model service returned invalid output.")); }
      if (code !== 0 || result.error) return reject(new Error(result.error || stderr || "The Python model service failed."));
      resolve(result);
    });
    child.stdin.end(JSON.stringify(payload));
  });
}

async function getLocalPorts() {
  const script = "$ErrorActionPreference='SilentlyContinue'; $items=@(); Get-NetTCPConnection -State Listen | ForEach-Object { $items += [pscustomobject]@{protocol='TCP';address=$_.LocalAddress;port=[int]$_.LocalPort;pid=[int]$_.OwningProcess;state='LISTENING'} }; Get-NetUDPEndpoint | ForEach-Object { $items += [pscustomobject]@{protocol='UDP';address=$_.LocalAddress;port=[int]$_.LocalPort;pid=[int]$_.OwningProcess;state='BOUND'} }; ConvertTo-Json -InputObject @($items) -Compress";
  const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, maxBuffer: 2 * 1024 * 1024 });
  let ports = [];
  try { const parsed = JSON.parse(stdout.trim() || "[]"); ports = Array.isArray(parsed) ? parsed : [parsed]; } catch { throw new Error("Windows did not return a readable local port inventory."); }
  const unique = new Map();
  for (const item of ports) unique.set(`${item.protocol}|${item.address}|${item.port}|${item.pid}`, item);
  ports = [...unique.values()].sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
  await runPython("ports", { capturedAt: new Date().toISOString(), ports });
  const commonPorts = [20,21,22,23,25,53,80,110,135,139,143,443,445,1433,1521,3306,3389,5432,5173,5900,6379,8080,8443,27017].map((port) => ({
    port,
    protocols: ["TCP", "UDP"].filter((protocol) => ports.some((item) => item.port === port && item.protocol === protocol)),
    status: ports.some((item) => item.port === port) ? "OPEN" : "NOT LISTENING"
  }));
  return { capturedAt: new Date().toISOString(), ports, commonPorts, database: path.join(ROOT, "data", "soc_analyst.sqlite3"), pollIntervalSeconds: 5, scope: "Local machine listener/bound-endpoint inventory. Not a network or packet-capture scan." };
}

async function getLiveFlows() {
  const script = "$ErrorActionPreference='SilentlyContinue'; $items=@(); Get-NetTCPConnection -State Established | ForEach-Object { $local=[int]$_.LocalPort; $remote=[int]$_.RemotePort; $dest=if($local -ge 49152 -and $remote -lt 49152){$remote}else{$local}; $age=0.0; if($_.CreationTime){$age=[Math]::Max(0,([DateTimeOffset]::UtcNow - $_.CreationTime.ToUniversalTime()).TotalSeconds)}; $items += [pscustomobject]@{protocol='TCP';localAddress=[string]$_.LocalAddress;localPort=$local;remoteAddress=[string]$_.RemoteAddress;remotePort=$remote;destinationPort=$dest;durationSeconds=[Math]::Round($age,2);pid=[int]$_.OwningProcess} }; ConvertTo-Json -InputObject @($items) -Compress";
  const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, maxBuffer: 4 * 1024 * 1024 });
  let items = [];
  try { const parsed = JSON.parse(stdout.trim() || "[]"); items = Array.isArray(parsed) ? parsed : [parsed]; } catch { throw new Error("Windows did not return a readable active connection list."); }
  const flows = items.slice(0, 5000).map((item) => ({
    ...item,
    key: JSON.stringify([item.protocol, item.localAddress, item.localPort, item.remoteAddress, item.remotePort, item.pid])
  }));
  return runPython("live-flows", { flows });
}

async function scanLocalHost() {
  const script = "$ErrorActionPreference='SilentlyContinue'; $fw=@(Get-NetFirewallProfile | ForEach-Object {[pscustomobject]@{name=$_.Name;enabled=[bool]$_.Enabled}}); $mp=Get-MpComputerStatus; $rdp=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'; $smb=$null; try {$smb=[bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol} catch {}; $os=Get-CimInstance Win32_OperatingSystem; $listeners=@(Get-NetTCPConnection -State Listen | Select-Object -First 500 | ForEach-Object {[pscustomobject]@{address=$_.LocalAddress;port=[int]$_.LocalPort;pid=[int]$_.OwningProcess}}); [pscustomobject]@{computer=$env:COMPUTERNAME;os=$os.Caption;version=$os.Version;firewallProfiles=$fw;defenderRealTime=if($mp){[bool]$mp.RealTimeProtectionEnabled}else{$null};defenderAntivirus=if($mp){[bool]$mp.AntivirusEnabled}else{$null};rdpEnabled=if($rdp){[int]$rdp.fDenyTSConnections -eq 0}else{$null};smb1Enabled=$smb;listeners=$listeners} | ConvertTo-Json -Depth 5 -Compress";
  const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, maxBuffer: 3 * 1024 * 1024, timeout: 25000 });
  const host = JSON.parse(stdout.trim());
  const defenderScript = "$ErrorActionPreference='Stop'; try { $null = Start-MpScan -ScanType FullScan -ErrorAction Stop; [pscustomobject]@{started=$true;message='Windows Defender accepted a full system scan request. Check Windows Security for scan progress and results.'} | ConvertTo-Json -Compress } catch { [pscustomobject]@{started=$false;message=('Windows Defender full scan could not be started: ' + $_.Exception.Message)} | ConvertTo-Json -Compress }";
  try {
    const scanResult = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", defenderScript], { windowsHide: true, maxBuffer: 256 * 1024, timeout: 45000 });
    host.defenderScan = JSON.parse(scanResult.stdout.trim());
  } catch (error) {
    const reason = /access is denied|unauthorized|administrator|elevation/i.test(error.message)
      ? "Windows Defender denied the scan request. Close this server and restart it from an Administrator PowerShell window, then retry."
      : `Windows Defender full scan request failed: ${error.message}`;
    host.defenderScan = { started: false, message: reason };
  }
  const checks = [];
  const add = (id, title, passed, detail, severity = "medium") => checks.push({ id, title, passed: Boolean(passed), detail, severity: passed ? "info" : severity });
  const firewalls = host.firewallProfiles || [];
  add("firewall", "Windows Firewall profiles", firewalls.length > 0 && firewalls.every((p) => p.enabled), firewalls.length ? firewalls.map((p) => `${p.name}: ${p.enabled ? "enabled" : "disabled"}`).join("; ") : "Firewall profile status could not be read.", "high");
  add("defender", "Microsoft Defender real-time protection", host.defenderRealTime === true, host.defenderRealTime === null ? "Defender status is unavailable on this host." : `Real-time protection ${host.defenderRealTime ? "is enabled" : "is disabled"}.`, "high");
  add("defender-full-scan", "Windows Defender full system scan request", host.defenderScan.started, host.defenderScan.message, "high");
  add("rdp", "Remote Desktop exposure", host.rdpEnabled === false, host.rdpEnabled === null ? "RDP configuration could not be read." : `RDP is ${host.rdpEnabled ? "enabled" : "disabled"}.`, "medium");
  add("smb1", "Legacy SMBv1 protocol", host.smb1Enabled === false, host.smb1Enabled === null ? "SMBv1 status is unavailable." : `SMBv1 is ${host.smb1Enabled ? "enabled" : "disabled"}.`, "high");
  const adminPorts = [22, 135, 445, 3389, 5985, 5986];
  const exposed = (host.listeners || []).filter((item) => adminPorts.includes(item.port) && ["0.0.0.0", "::"].includes(item.address));
  add("admin-listeners", "Wildcard-bound administrative listeners", exposed.length === 0, exposed.length ? `Review listening ports: ${[...new Set(exposed.map((p) => p.port))].join(", ")}.` : "No wildcard-bound listener from the configured administrative-port review list was found.", "medium");
  const project = await scanProject(ROOT, { host: HOST, securityHeaders: SECURITY_HEADERS, publicFiles: [...PUBLIC_FILES], maxBodyBytes: MAX_BODY_BYTES, reportFilenamePattern: REPORT_FILENAME_PATTERN });
  for (const check of project.checks) checks.push({ ...check, id: `project-${check.id}`, title: `Project: ${check.title}` });
  const baselineChecks = checks.filter((check) => check.id !== "defender-full-scan");
  const passed = baselineChecks.filter((check) => check.passed).length;
  return { scanId: `host-${Date.now()}`, target: `${host.computer || "Local"} Windows host and AI SOC project`, scannedAt: new Date().toISOString(), score: Math.round(passed / baselineChecks.length * 100), status: passed === baselineChecks.length ? "BASELINE CHECKS PASSED" : "REVIEW FINDINGS", passed, total: baselineChecks.length, host: { computer: host.computer, os: host.os, version: host.version, listenerCount: (host.listeners || []).length }, defenderScan: host.defenderScan, phases: ["Windows host inventory", "Defender full-scan request", "Firewall and protection posture", "Remote access and service exposure", "Project baseline and audit"], checks, findings: baselineChecks.filter((check) => !check.passed), scope: "Requests a Windows Defender full scan and performs read-only Windows host and local project baseline checks. The baseline score is not a malware scan verdict or a guarantee that the computer is vulnerability-free." };
}

function pdfText(value) {
  return String(value ?? "")
    .normalize("NFKD")
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/[()\\]/g, "\\$&");
}

function wrapText(value, maxLength = 88) {
  const words = String(value ?? "").split(/\s+/);
  const lines = [];
  let line = "";
  for (const word of words) {
    const next = line ? `${line} ${word}` : word;
    if (next.length > maxLength && line) {
      lines.push(line);
      line = word;
    } else {
      line = next;
    }
  }
  if (line) lines.push(line);
  return lines;
}

function makeIncidentPdf(incident, generatedAt) {
  const lines = [
    "AI SOC ANALYST - INCIDENT REPORT",
    "",
    `Incident: ${incident.id}`,
    `Generated: ${generatedAt}`,
    "",
    "INCIDENT DETAILS",
    `Timestamp: ${incident.timestamp}`,
    `Source IP: ${incident.sourceIp}`,
    `Target IP: ${incident.targetIp}`,
    `Threat category: ${incident.threat}`,
    `MITRE ATT&CK technique: ${incident.mitreId}`,
    `Model confidence: ${incident.confidence}`,
    `Risk score: ${incident.risk}/100`,
    `Severity: ${incident.severity}`,
    `Response status: ${incident.status}`,
    "",
    "ANALYST NOTES",
    ...wrapText("This report summarizes the alert details supplied by the AI SOC Analyst dashboard. Validate findings against source telemetry before taking action."),
    "",
    "RESPONSE CONTROL",
    ...wrapText("High-impact response actions require analyst approval. This report does not indicate that containment was executed."),
  ];
  const content = ["BT", "/F1 10 Tf", "50 744 Td", "14 TL"];
  lines.forEach((line, index) => {
    if (index > 0) content.push("T*");
    const size = index === 0 ? 16 : ([5, 16, 19].includes(index) ? 12 : 10);
    if (size !== 10) content.push(`/F1 ${size} Tf`);
    content.push(`(${pdfText(line)}) Tj`);
    if (size !== 10) content.push("/F1 10 Tf");
  });
  content.push("ET");
  const stream = content.join("\n");
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    `<< /Length ${Buffer.byteLength(stream, "ascii")} >>\nstream\n${stream}\nendstream`,
  ];
  let pdf = "%PDF-1.4\n%AI SOC Report\n";
  const offsets = [0];
  for (let index = 0; index < objects.length; index += 1) {
    offsets.push(Buffer.byteLength(pdf, "ascii"));
    pdf += `${index + 1} 0 obj\n${objects[index]}\nendobj\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf, "ascii");
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets.slice(1)) pdf += `${String(offset).padStart(10, "0")} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  return Buffer.from(pdf, "ascii");
}

function cleanIncident(input) {
  const incident = {
    id: String(input?.id || "").trim(),
    timestamp: String(input?.timestamp || "").trim(),
    sourceIp: String(input?.sourceIp || "").trim(),
    targetIp: String(input?.targetIp || "").trim(),
    threat: String(input?.threat || "").trim(),
    mitreId: String(input?.mitreId || "").trim(),
    confidence: String(input?.confidence || "").trim(),
    risk: Number(input?.risk),
    severity: String(input?.severity || "").trim(),
    status: String(input?.status || "").trim(),
  };
  if (!/^INC-[A-Z0-9-]{1,20}$/.test(incident.id) || !incident.threat || !incident.sourceIp || !incident.targetIp || !Number.isFinite(incident.risk)) {
    throw new Error("Select a valid incident before generating a report.");
  }
  for (const [key, value] of Object.entries(incident)) {
    if (typeof value === "string" && value.length > 180) throw new Error(`Incident field ${key} is too long.`);
  }
  incident.risk = Math.max(0, Math.min(100, Math.round(incident.risk)));
  return incident;
}

async function listReports() {
  await fs.promises.mkdir(REPORT_DIR, { recursive: true });
  const files = await fs.promises.readdir(REPORT_DIR, { withFileTypes: true });
  const reports = await Promise.all(files.filter((entry) => entry.isFile() && entry.name.endsWith(".pdf")).map(async (entry) => {
    const filePath = path.join(REPORT_DIR, entry.name);
    const stat = await fs.promises.stat(filePath);
    return { fileName: entry.name, size: stat.size, createdAt: stat.mtime.toISOString() };
  }));
  return reports.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

async function generateReport(req, res) {
  try {
    const payload = JSON.parse(await readBody(req));
    let incident;
    let alertId = null;
    if (payload.alertId) {
      const result = await runPython("alerts");
      const alert = result.records.find((row) => row.id === Number(payload.alertId));
      if (!alert) throw new Error("Select a stored alert before generating its report.");
      alertId = alert.id;
      incident = cleanIncident({
        id: `INC-${String(alert.id).padStart(5, "0")}`,
        timestamp: alert.created_at,
        sourceIp: alert.source_address || "Local host telemetry",
        targetIp: alert.target_address || "Local host",
        threat: alert.category,
        mitreId: alert.mitre_id,
        confidence: `${Math.round(alert.confidence * 100)}%`,
        risk: alert.risk_score,
        severity: alert.severity,
        status: alert.response_status,
      });
    } else {
      incident = cleanIncident(payload.incident);
    }
    await fs.promises.mkdir(REPORT_DIR, { recursive: true });
    const generatedAt = new Date().toISOString();
    const stamp = generatedAt.replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
    const fileName = `Incident_Report_${incident.id}_${stamp}.pdf`;
    const pdf = makeIncidentPdf(incident, generatedAt);
    await fs.promises.writeFile(path.join(REPORT_DIR, fileName), pdf);
    if (alertId) await runPython("report", { alertId, filename: fileName, sizeBytes: pdf.length, actor: req.analyst.username });
    sendJson(res, 201, { fileName, downloadUrl: `/api/reports/${encodeURIComponent(fileName)}` });
  } catch (error) {
    sendJson(res, 400, { error: error.message || "Could not generate the report." });
  }
}

async function serveReport(res, fileName) {
  if (!REPORT_FILENAME_PATTERN.test(fileName)) {
    sendJson(res, 404, { error: "Report not found." });
    return;
  }
  const filePath = path.join(REPORT_DIR, fileName);
  try {
    const content = await fs.promises.readFile(filePath);
    res.writeHead(200, {
      "Content-Type": "application/pdf",
      "Content-Length": content.length,
      "Content-Disposition": `attachment; filename="${fileName}"`,
      ...SECURITY_HEADERS,
      "Cache-Control": "no-store",
    });
    res.end(content);
  } catch {
    sendJson(res, 404, { error: "Report not found." });
  }
}

function serveFile(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  let requestedPath;
  try {
    requestedPath = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400, SECURITY_HEADERS);
    res.end("Bad request");
    return;
  }

  if (!PUBLIC_FILES.has(requestedPath)) {
    res.writeHead(404, SECURITY_HEADERS);
    res.end("Not found");
    return;
  }

  const fileName = requestedPath === "/" ? "index.html" : requestedPath.slice(1);
  const filePath = path.join(ROOT, fileName);

  fs.readFile(filePath, (error, content) => {
    if (error) {
      res.writeHead(404, SECURITY_HEADERS);
      res.end("Not found");
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": mimeTypes[ext] || "application/octet-stream" });
    res.end(content);
  });
}

async function pollWindowsSecurityEvents() {
  const script = "$start=(Get-Date).AddMinutes(-10); $records=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,1102;StartTime=$start} -MaxEvents 100 -ErrorAction Stop | ForEach-Object {[pscustomobject]@{recordId=[long]$_.RecordId;eventId=[int]$_.Id;time=$_.TimeCreated.ToUniversalTime().ToString('o');provider=$_.ProviderName;message=$_.Message}}; ConvertTo-Json -InputObject @($records) -Depth 4 -Compress";
  const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, maxBuffer: 4 * 1024 * 1024, timeout: 20000 });
  let records = [];
  try { const data = JSON.parse(stdout.trim() || "[]"); records = Array.isArray(data) ? data : [data]; } catch { throw new Error("Could not parse Windows Security event records."); }
  const events = [];
  for (const record of records) {
    const raw = String(record.message || "").slice(0, 4000);
    const result = await runPython("ingest", { eventKey: `winevt:${record.recordId}`, observedAt: record.time, source: "WINDOWS_SECURITY_EVENT_LOG", eventType: record.eventId === 4625 ? "failed_authentication" : record.eventId === 4624 ? "successful_authentication" : "security_log_cleared", raw, sourceAddress: "", targetAddress: "", protocol: "HOST_EVENT", features: {} });
    events.push({ eventId: record.eventId, result });
  }
  return { polled: records.length, ingested: events.filter((item) => item.result.eventId).length, events };
}

async function pollWazuhAlerts() {
  const endpoint = process.env.WAZUH_API_URL;
  const token = process.env.WAZUH_API_TOKEN;
  if (!endpoint || !token) throw new Error("Set WAZUH_API_URL to an alert-feed endpoint and WAZUH_API_TOKEN before polling.");
  const response = await fetch(endpoint, { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" }, signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(`Wazuh alert feed returned HTTP ${response.status}.`);
  const body = await response.json();
  const records = Array.isArray(body) ? body : body.records || body.events || body.alerts || body.data?.affected_items || [];
  if (!Array.isArray(records)) throw new Error("Wazuh response did not contain an alert array.");
  const results = [];
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index] || {};
    const rule = record.rule || record.alert?.rule || {};
    const data = record.data || record.alert?.data || {};
    const raw = String(record.full_log || record.message || rule.description || JSON.stringify(record)).slice(0, 4000);
    const identifier = record._id || record.id || record.timestamp || `${Date.now()}-${index}`;
    results.push(await runPython("ingest", {
      eventKey: `wazuh:${identifier}`, observedAt: record.timestamp || record["@timestamp"] || new Date().toISOString(),
      source: "WAZUH_SIEM", eventType: rule.id ? `wazuh_rule_${rule.id}` : "wazuh_alert", raw,
      sourceAddress: data.srcip || data.source_ip || "", targetAddress: data.dstip || data.destination_ip || "",
      protocol: data.protocol || "SIEM_ALERT", destinationPort: Number(data.dstport || data.destination_port || 0) || null,
      features: record.features && typeof record.features === "object" ? record.features : {},
    }));
  }
  return { polled: records.length, ingested: results.length, results };
}

async function getLocalChatContext() {
  const [flowsResult, portsResult, statusResult, settingsResult] = await Promise.allSettled([getLiveFlows(), getLocalPorts(), runPython("status"), runPython("settings")]);
  return {
    flows: flowsResult.status === "fulfilled" ? flowsResult.value : null,
    ports: portsResult.status === "fulfilled" ? portsResult.value : null,
    status: statusResult.status === "fulfilled" ? statusResult.value : null,
    settings: settingsResult.status === "fulfilled" ? settingsResult.value : null,
  };
}

function localChatAnswer(question, context) {
  const q = question.toLowerCase();
  const flows = context.flows;
  const ports = context.ports;
  const status = context.status;
  const tcp = ports?.ports.filter((item) => item.protocol === "TCP").length;
  const udp = ports?.ports.filter((item) => item.protocol === "UDP").length;
  const pending = status?.pendingAlerts || [];
  const currentAlerts = flows?.alertCount ?? 0;
  const scan = status?.lastScan;
  const threshold = Math.round((context.settings?.model_threshold ?? 0.80) * 100);

  if (/port/.test(q)) {
    return ports
      ? `Live local port snapshot: ${tcp} TCP listeners and ${udp} UDP endpoints. ${ports.commonPorts.filter((item) => item.status === "OPEN").length} common service ports currently have a local endpoint; the others are marked not listening. This reads the local Windows socket table and does not test firewall reachability.`
      : "I could not read the Windows port table just now. Refresh Live Ports and try again.";
  }
  if (/next|what should|respond|response|recommend/.test(q)) {
    if (currentAlerts || pending.length) {
      const alert = pending[0];
      return `${currentAlerts} current TCP connection(s) crossed the ${threshold}% model review threshold. Review the destination, process ID, and connection age in Live Traffic, then validate with endpoint and network logs. ${alert ? `The latest pending recommendation is dataset class ${alert.predicted_label} at ${Math.round(alert.confidence * 100)}% model confidence.` : ""} Any approved action in this prototype is simulated and does not block traffic.`;
    }
    return `No current live TCP connection crossed the ${threshold}% review threshold${flows ? ` (${flows.checkedCount} connections scored)` : ""}. Continue monitoring Live Traffic and review scan findings. The model uses destination port and connection age, so validate any future alert with endpoint and network telemetry.`;
  }
  if (/risk|highest|alert|threat|attack/.test(q)) {
    if (currentAlerts) {
      const list = (flows.flows || []).filter((item) => item.isAttack).slice(0, 3).map((item) => `${item.remoteAddress}:${item.remotePort} (${Math.round(item.confidence * 100)}%)`).join(", ");
      return `${currentAlerts} live connection(s) are flagged for analyst review: ${list}. These are model candidates, not confirmed incidents. Verify the process and supporting logs before taking action.`;
    }
    return `There are no active high-confidence model flags in the latest TCP snapshot. ${pending.length ? `${pending.length} older recommendation(s) remain pending in the audit history.` : "The dashboard requires at least 80% model confidence to flag a connection."} This does not prove the system is threat-free.`;
  }
  if (/model|train|dataset|accuracy/.test(q)) {
    const training = status?.training;
    return training
      ? `The CICIDS2017 model was trained on ${training.rowsUsed.toLocaleString()} sampled records. Live scoring uses destination port and flow duration only. Dataset holdout metrics are not presented as live-system performance. Live model: ${status.liveTrained ? "loaded" : "not available"}.`
      : "No completed CICIDS2017 training run is recorded. Open Dataset Manager and select Train Model.";
  }
  if (/scan|safe|vulnerab/.test(q)) {
    return scan
      ? `The latest Windows host and project baseline scan was ${scan.status} with a ${scan.score}% baseline check score at ${new Date(scan.scanned_at).toLocaleString()}. The dashboard requests a Windows Defender full scan; check Windows Security for scan progress and malware results. The baseline score is not a malware verdict.`
      : "No host scan is recorded yet. Open System Security Scan and select Start full system scan to request Windows Defender scanning and run host baseline checks.";
  }
  if (/current|situation|status|overview/.test(q)) {
    const flowLine = flows ? `${flows.checkedCount} established TCP connections scored; ${currentAlerts} crossed the 80% review threshold.` : "Live flow telemetry is unavailable in this snapshot.";
    const portLine = ports ? `${tcp} TCP listeners and ${udp} UDP endpoints are currently reported by Windows.` : "The local port inventory is unavailable.";
    const scanLine = scan ? `The latest host baseline scan was ${scan.status} (${scan.score}%).` : "No host scan is recorded yet.";
    return `Local SOC snapshot: ${flowLine} ${portLine} ${scanLine} ${status?.liveTrained ? "The CICIDS live-flow model is loaded." : "The CICIDS live-flow model is not trained."} Review Windows Security for Defender full-scan progress and malware results.`;
  }
  return `I’m in local mode and can use current dashboard data. Ask about the current situation, live TCP flows, ports, model training, scan results, or next steps. ${API_KEY ? "Online intelligence is temporarily unavailable." : "Online web search is not configured on this server."}`;
}

async function handleChat(req, res) {
  let question;
  try {
    const payload = JSON.parse(await readBody(req));
    question = String(payload.question || "").trim();
    if (!question) {
      sendJson(res, 400, { answer: "Ask about the dashboard, live flows, ports, scan, or model." });
      return;
    }
  } catch {
    sendJson(res, 400, { answer: "I could not read that question. Please try again." });
    return;
  }

  const context = await getLocalChatContext();
  if (!API_KEY) {
    sendJson(res, 200, { answer: localChatAnswer(question, context), mode: "local" });
    return;
  }

  try {
    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${API_KEY}` },
      body: JSON.stringify({
        model: MODEL,
        tools: [{ type: "web_search", search_context_size: "medium", user_location: { type: "approximate", country: "IN", timezone: "Asia/Kolkata" } }],
        instructions: [
          "You are Nova, a friendly AI co-worker for a Security Operations Center analyst.",
          "Be conversational and brief. Use verified local dashboard context as the source for current system status.",
          "Use web search only for current cyber news, attack details, CVEs, tools, indicators, or outside information.",
          "Do not claim an action was completed unless dashboard context says so. Simulated response approvals do not block traffic.",
          "Avoid markdown tables."
        ].join(" "),
        input: [{ role: "user", content: [{ type: "input_text", text: `Verified local dashboard context:\n${JSON.stringify(context, null, 2)}\n\nAnalyst question:\n${question}` }] }]
      })
    });
    if (!response.ok) throw new Error(`Online request returned ${response.status}`);
    const data = await response.json();
    sendJson(res, 200, { answer: data.output_text || localChatAnswer(question, context), mode: data.output_text ? "online" : "local" });
  } catch {
    sendJson(res, 200, { answer: `${localChatAnswer(question, context)}\n\nOnline intelligence was unavailable, so this answer uses local dashboard data.`, mode: "local" });
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  // Cookies are host-scoped. Always use the same loopback hostname so localhost
  // and 127.0.0.1 cannot appear to lose the analyst session on refresh.
  if (url.hostname.toLowerCase() === "localhost") {
    res.writeHead(308, { ...SECURITY_HEADERS, Location: `http://127.0.0.1:${PORT}${url.pathname}${url.search}`, "Cache-Control": "no-store" });
    res.end();
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/auth/status") {
    runPython("auth-status", { sessionToken: readSessionCookie(req) }).then((result) => {
      if (result.authenticated) setSessionCookie(res, readSessionCookie(req));
      sendJson(res, 200, result);
    }).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && ["/api/auth/bootstrap", "/api/auth/login"].includes(url.pathname)) {
    try {
      const body = JSON.parse(await readBody(req));
      const result = await runPython(url.pathname.endsWith("bootstrap") ? "auth-bootstrap" : "auth-login", body);
      setSessionCookie(res, result.sessionToken);
      sendJson(res, 200, { analyst: result.analyst, expiresAt: result.expiresAt });
    } catch (error) { sendJson(res, 400, { error: error.message }); }
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/auth/logout") {
    try { await runPython("auth-logout", { sessionToken: readSessionCookie(req) }); clearSessionCookie(res); sendJson(res, 200, { loggedOut: true }); }
    catch (error) { sendJson(res, 500, { error: error.message }); }
    return;
  }

  const isAuthEndpoint = url.pathname.startsWith("/api/auth/") || url.pathname === "/api/health";
  if (url.pathname.startsWith("/api/") && !isAuthEndpoint) {
    try {
      const auth = await runPython("auth-status", { sessionToken: readSessionCookie(req) });
      if (auth.setupRequired || !auth.authenticated) {
        sendJson(res, 401, { error: auth.setupRequired ? "ANALYST_SETUP_REQUIRED" : "ANALYST_LOGIN_REQUIRED" });
        return;
      }
      req.analyst = auth.analyst;
    } catch (error) { sendJson(res, 503, { error: `Local analyst session check failed: ${error.message}` }); return; }
  }

  if (req.method === "GET" && url.pathname === "/api/health") {
    sendJson(res, 200, { status: "ok", service: "ai-soc-analyst", reports: true, scan: true, chat: true, chatMode: API_KEY ? "online" : "local", authentication: true });
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/alerts") {
    runPython("alerts").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/events") {
    runPython("events").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/settings") {
    runPython("settings").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/settings") {
    readBody(req).then((body) => JSON.parse(body)).then(async (payload) => {
      const results = [];
      if (payload.model_threshold !== undefined) results.push(await runPython("setting", { key: "model_threshold", value: Number(payload.model_threshold), actor: req.analyst.username }));
      if (payload.asset_criticality !== undefined) results.push(await runPython("setting", { key: "asset_criticality", value: payload.asset_criticality, actor: req.analyst.username }));
      return results;
    }).then((settings) => sendJson(res, 200, { settings })).catch((error) => sendJson(res, 400, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/ingest") {
    readBody(req).then((body) => runPython("ingest", JSON.parse(body))).then((result) => sendJson(res, 201, result)).catch((error) => sendJson(res, 400, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/connectors/syslog") {
    readBody(req).then((body) => {
      const payload = JSON.parse(body);
      return runPython("ingest", { ...payload, source: "LINUX_SYSLOG", eventType: "syslog", raw: payload.raw || payload.message || "" });
    }).then((result) => sendJson(res, 201, result)).catch((error) => sendJson(res, 400, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/simulator/run") {
    readBody(req).then((body) => runPython("simulate", JSON.parse(body))).then((result) => sendJson(res, 201, result)).catch((error) => sendJson(res, 400, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/alerts/respond") {
    try {
      const payload = JSON.parse(await readBody(req));
      const result = await handleAlertResponse(payload, req.analyst.username);
      sendJson(res, 200, result);
    } catch (error) { sendJson(res, error.statusCode || 400, { error: error.message }); }
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/alerts/firewall/remove") {
    try {
      const payload = JSON.parse(await readBody(req));
      const target = await runPython("firewall-rule-target", { alertId: Number(payload.alertId) });
      const removed = await removeWindowsFirewallBlock(target.firewall);
      const result = await runPython("record-firewall-unblock", { alertId: target.alertId, analyst: req.analyst.username, firewall: target.firewall });
      if (!removed.removed) result.message = `The firewall rule was already absent; its audit status is now cleared for ${target.firewall.remoteAddress}:${target.firewall.remotePort}.`;
      sendJson(res, 200, result);
    } catch (error) { sendJson(res, error.statusCode || 400, { error: error.message }); }
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/connectors/status") {
    sendJson(res, 200, { connectors: [
      { id: "cicids-csv", name: "CICIDS2017 CSV / Model", status: fs.existsSync(DATASET_PATH) ? "CONNECTED" : "MISSING_DATASET" },
      { id: "windows-tcp", name: "Windows TCP connection table", status: "CONNECTED" },
      { id: "windows-event-log", name: "Windows Security Event Log", status: "AVAILABLE_ON_POLL" },
      { id: "linux-syslog", name: "Linux Syslog HTTP ingestion", status: "READY" },
      { id: "wazuh", name: "Wazuh SIEM", status: process.env.WAZUH_API_URL && process.env.WAZUH_API_TOKEN ? "CONFIGURED" : "NOT_CONFIGURED" },
      { id: "aws-cloudtrail", name: "AWS CloudTrail", status: process.env.AWS_ACCESS_KEY_ID ? "CONFIGURED" : "FUTURE_WORK" },
      { id: "azure-sentinel", name: "Azure Sentinel", status: process.env.AZURE_SENTINEL_URL && process.env.AZURE_SENTINEL_TOKEN ? "CONFIGURED" : "FUTURE_WORK" },
    ] });
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/connectors/windows-events/poll") {
    pollWindowsSecurityEvents().then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 403, { error: `Windows Security log is unavailable: ${error.message}` }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/connectors/wazuh/poll") {
    pollWazuhAlerts().then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 502, { error: error.message }));
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/ports") {
    getLocalPorts().then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/live-flows") {
    getLiveFlows().then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 503, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/live-flows/response") {
    try {
      const payload = JSON.parse(await readBody(req));
      const target = await runPython("live-response-id", payload);
      const decision = String(payload.decision || "").toLowerCase() === "approve" ? "APPROVE" : "REJECT";
      sendJson(res, 200, await handleAlertResponse({ alertId: target.alertId, decision }, req.analyst.username));
    } catch (error) { sendJson(res, error.statusCode || 400, { error: error.message }); }
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/model/status") {
    runPython("status").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/dataset") {
    runPython("inspect").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/model/train") {
    runPython("train").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/dataset/import") {
    runPython("import-dataset").then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/predict") {
    readBody(req).then((body) => runPython("predict", JSON.parse(body))).then((result) => sendJson(res, 200, result)).catch((error) => sendJson(res, 400, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/scan") {
    scanLocalHost().then((result) => runPython("scan", result).then(() => sendJson(res, 200, result))).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/project-scan") {
    scanProject(ROOT, { host: HOST, securityHeaders: SECURITY_HEADERS, publicFiles: [...PUBLIC_FILES], maxBodyBytes: MAX_BODY_BYTES, reportFilenamePattern: REPORT_FILENAME_PATTERN })
      .then((result) => runPython("scan", result).then(() => sendJson(res, 200, result))).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/reports") {
    listReports().then((reports) => sendJson(res, 200, { reports })).catch((error) => sendJson(res, 500, { error: error.message }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/reports") {
    generateReport(req, res);
    return;
  }

  if (req.method === "GET" && url.pathname.startsWith("/api/reports/")) {
    serveReport(res, path.basename(decodeURIComponent(url.pathname.slice("/api/reports/".length))));
    return;
  }

  if (req.method === "POST" && req.url === "/api/chat") {
    handleChat(req, res);
    return;
  }

  if (req.method === "GET") {
    serveFile(req, res);
    return;
  }

  res.writeHead(405, SECURITY_HEADERS);
  res.end("Method not allowed");
});

server.listen(PORT, HOST, () => {
  fs.promises.mkdir(REPORT_DIR, { recursive: true }).catch((error) => console.error("Could not create report archive:", error.message));
  runPython("init").then((result) => console.log(`SQLite database: ${result.database}`)).catch((error) => console.error("SQLite initialization failed:", error.message));
  console.log(`AI SOC Analyst Project Model running at http://${HOST}:${PORT}`);
  if (!API_KEY) {
    console.log("Nova local dashboard mode is available. Set OPENAI_API_KEY only if online web intelligence is desired.");
  }
});
