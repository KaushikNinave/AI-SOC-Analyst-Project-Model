$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $shellPath = (Get-Process -Id $PID).Path
    $quotedScript = '"' + $PSCommandPath + '"'
    Start-Process -FilePath $shellPath -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $quotedScript" -Verb RunAs | Out-Null
    exit
}

$projectRoot = Split-Path -Parent $PSCommandPath
$listener = Get-NetTCPConnection -State Listen -LocalPort 5173 -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listener) {
    $health = $null
    try { $health = Invoke-RestMethod -Uri "http://127.0.0.1:5173/api/health" -TimeoutSec 2 } catch {}
    if ($health.service -ne "ai-soc-analyst") {
        throw "Port 5173 is being used by another service. Stop that service before starting this dashboard."
    }
    Stop-Process -Id $listener.OwningProcess -Force
    Start-Sleep -Milliseconds 700
}

Set-Location -LiteralPath $projectRoot
$nodePath = (Get-Command node.exe).Source
$stdoutPath = Join-Path $env:TEMP "ai-soc-analyst-server.stdout.log"
$stderrPath = Join-Path $env:TEMP "ai-soc-analyst-server.stderr.log"
$server = Start-Process -WindowStyle Hidden -FilePath $nodePath -ArgumentList "server.js" -WorkingDirectory $projectRoot -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
$ready = $false
for ($attempt = 0; $attempt -lt 12; $attempt++) {
    Start-Sleep -Seconds 1
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:5173/api/health" -TimeoutSec 2
        if ($health.service -eq "ai-soc-analyst") { $ready = $true; break }
    } catch {}
}
if (-not $ready) {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    Get-Content -LiteralPath $stderrPath -ErrorAction SilentlyContinue -Tail 20
    throw "The elevated AI SOC server did not become healthy. Check the server error output above."
}
Write-Host "AI SOC Analyst is running with Administrator rights at http://127.0.0.1:5173"
