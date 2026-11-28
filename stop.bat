@echo off
"%~dp0AEROWINGS.exe" /stop
echo AEROWINGS DarkWeb stopped. Port 5010 is free.
timeout /t 2 >nul
