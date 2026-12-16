@echo off
chcp 65001 > nul
cd /d "%~dp0"
echo ==================================================
echo   ローカルぺちゃくちゃ 近接ボイスチャット起動中...
echo ==================================================
explorer "http://localhost:3000"
node server.js
pause
