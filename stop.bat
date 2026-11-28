@echo off
"%~dp0AeroWings.exe" /stop
echo AeroWings DarkWeb stopped. Port 5010 is free.
timeout /t 2 >nul
