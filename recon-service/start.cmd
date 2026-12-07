@echo off
rem Локальный сервис разведки (nmap по белому списку). http://127.0.0.1:8799
cd /d "%~dp0"
python -I server.py
pause
