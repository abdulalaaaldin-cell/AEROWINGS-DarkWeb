@echo off
echo Stopping ReconForge server on port 5000...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :5000 ^| findstr LISTENING') do taskkill /F /PID %%a
echo Done!
timeout /t 2 >nul
