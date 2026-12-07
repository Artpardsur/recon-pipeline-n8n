@echo off
chcp 65001 >nul
rem Конвейер разведки: recon-service + Ollama + n8n, затем один прогон.
rem   двойной клик            — пассивный прогон по scanme.nmap.org
rem   run.cmd --active   — пассив + nmap (не чаще 2-3 раз в день)
rem   run.cmd stop       — остановить всё
rem Черновики отчётов: recon-reports\, время этапов: recon-reports\timings.jsonl
cd /d "%~dp0recon-service"
if /i "%~1"=="stop" (
  python pipeline.py stop
  goto :end
)
python pipeline.py start
if errorlevel 1 goto :end
python pipeline.py run %*
:end
pause
