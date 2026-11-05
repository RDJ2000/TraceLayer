@echo off
REM Run the TraceLayer Phase 0 collector. Use an ELEVATED prompt for full coverage.
REM Optional: run-collector.cmd E:\cases   (write the case to an external drive)
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%~dp0..\cases"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Collect-TraceLayer.ps1" -OutRoot "%OUT%"
