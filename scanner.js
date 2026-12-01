const fs = require("fs/promises");
const path = require("path");

const SOURCE_FILES = ["server.js", "app.js", "index.html", "styles.css"];

async function scanProject(root, config) {
  const source = {};
  await Promise.all(SOURCE_FILES.map(async (file) => {
    source[file] = await fs.readFile(path.join(root, file), "utf8");
  }));

  const checks = [];
  const add = (id, title, passed, detail, recommendation = "") => {
    checks.push({ id, title, passed, severity: passed ? "none" : "high", detail, recommendation });
  };

  const requiredHeaders = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
  ];
  const headersPresent = requiredHeaders.every((name) => Boolean(config.securityHeaders[name]));
  add("security-headers", "Browser security headers", headersPresent,
    headersPresent ? "Content security, framing, MIME, referrer and permissions headers are configured." : "One or more browser security headers are missing.",
    "Configure the missing security response headers in the local server.");

  const loopbackOnly = config.host === "127.0.0.1" || config.host === "localhost";
  add("loopback-bind", "Local-only server binding", loopbackOnly,
    loopbackOnly ? `The server binds to ${config.host} and is not exposed to the local network.` : "The server is configured to bind beyond the local machine.",
    "Bind the development dashboard to 127.0.0.1.");

  const expectedFiles = ["/", "/index.html", "/app.js", "/styles.css"];
  const staticFilesRestricted = expectedFiles.every((file) => config.publicFiles.includes(file)) && config.publicFiles.length === expectedFiles.length;
  add("static-allowlist", "Public file allowlist", staticFilesRestricted,
    staticFilesRestricted ? "Only the dashboard HTML, CSS and JavaScript are served as public files." : "The public static-file list is missing or includes unexpected paths.",
    "Limit static responses to the dashboard's required public files.");

  const bodyLimitConfigured = Number.isInteger(config.maxBodyBytes) && config.maxBodyBytes > 0 && config.maxBodyBytes <= 1_000_000;
  add("request-size-limit", "Request body size limit", bodyLimitConfigured,
    bodyLimitConfigured ? `API request bodies are capped at ${config.maxBodyBytes.toLocaleString()} bytes.` : "The API request size limit is missing or too large.",
    "Apply a bounded request-body limit before parsing API input.");

  const combined = Object.values(source).join("\n");
  const hardcodedKey = /(?:sk-[A-Za-z0-9]{20,}|(?:api[_-]?key|secret|access[_-]?token)\s*[:=]\s*["'][A-Za-z0-9/+=_-]{24,}["'])/i.test(combined);
  add("embedded-secrets", "Source-code secret check", !hardcodedKey,
    hardcodedKey ? "A string matching a hard-coded credential pattern was found." : "No hard-coded API key or long-form secret pattern was found in the app source.",
    "Remove the credential from source and load it from an environment variable.");

  const dynamicEvaluation = /\beval\s*\(|\bnew\s+Function\s*\(/.test(source["app.js"]);
  add("dynamic-evaluation", "Unsafe dynamic code evaluation", !dynamicEvaluation,
    dynamicEvaluation ? "The frontend contains eval or dynamic Function construction." : "The frontend does not use eval or dynamic Function construction.",
    "Remove dynamic code execution and use explicit functions instead.");

  const externalScripts = /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i.test(source["index.html"]);
  add("external-scripts", "Third-party script loading", !externalScripts,
    externalScripts ? "The dashboard loads executable JavaScript from an external origin." : "The dashboard loads scripts from the local project only.",
    "Host reviewed frontend scripts locally or explicitly allowlist a trusted origin.");

  const reportValidation = config.reportFilenamePattern instanceof RegExp && /REPORT_FILENAME_PATTERN\.test/.test(source["server.js"]);
  add("report-path-validation", "Report download path validation", reportValidation,
    reportValidation ? "Report downloads are restricted to generated report filenames." : "The report download route does not have the expected filename validation.",
    "Validate report names and resolve downloads only inside the report archive.");

  const passed = checks.filter((check) => check.passed).length;
  const score = Math.round((passed / checks.length) * 100);
  const findings = checks.filter((check) => !check.passed);
  return {
    scanId: `scan-${Date.now()}`,
    target: "AI SOC Analyst Project Model (local source and server configuration)",
    scannedAt: new Date().toISOString(),
    score,
    status: findings.length ? "VULNERABILITIES FOUND" : "SYSTEM SAFE",
    passed,
    total: checks.length,
    checks,
    findings,
  };
}

module.exports = { scanProject };
