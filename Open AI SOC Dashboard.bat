@echo off
setlocal
cd /d "%~dp0"

rem Reuse the dashboard server if it is already running.
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $h=Invoke-RestMethod -Uri 'http://127.0.0.1:5173/api/health' -TimeoutSec 2; if ($h.service -ne 'ai-soc-analyst') { exit 2 } } catch { exit 1 }"
if errorlevel 2 (
  echo Port 5173 is being used by another application.
  pause
  exit /b 1
)
if errorlevel 1 (
  where node.exe >nul 2>nul || (
    echo Node.js was not found. Install Node.js or add it to PATH, then try again.
    pause
    exit /b 1
  )
  start "AI SOC Analyst Server" /min node.exe server.js
)

for /l %%i in (1,1,20) do (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $h=Invoke-RestMethod -Uri 'http://127.0.0.1:5173/api/health' -TimeoutSec 2; if ($h.service -eq 'ai-soc-analyst') { exit 0 } } catch {}; exit 1" >nul 2>nul
  if not errorlevel 1 goto open_dashboard
  timeout /t 1 /nobreak >nul
)
echo The dashboard server did not start. Check Node.js and the project files.
pause
exit /b 1

:open_dashboard
start "" "http://127.0.0.1:5173/"
endlocal
