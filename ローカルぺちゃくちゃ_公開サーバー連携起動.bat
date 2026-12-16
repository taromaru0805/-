@echo off
cd /d "%~dp0"
set "RELAY_URL=https://rokarupechiyakuchiyavc.onrender.com"
echo ==================================================
echo   LocalPechakucha - Relay Mode
echo   Target: %RELAY_URL%
echo ==================================================
explorer "https://rokarupechiyakuchiyavc.onrender.com/"
node server.js
pause
