@echo off
cd /d C:\Users\Khushi\Documents\AUreka\mirage_phase0_foundation
if not defined MIRAGE_POLICY_HMAC_KEY set MIRAGE_POLICY_HMAC_KEY=mirage-aureka-ps4-policy-hmac-2026
start "Mirage Qwen3-4B (8080)" cmd /k llama-server -hf unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M --host 127.0.0.1 --port 8080 -c 4096 -np 1 -t 6 -ctk q8_0 -ctv q8_0 -fa on
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | Where-Object { $_ -gt 0 } | ForEach-Object { Stop-Process -Id $_ -Force }"
set MIRAGE_LLAMA_URL=http://127.0.0.1:8080
set MIRAGE_AI_MODE=live
start "" /min cmd /c "timeout /t 6 /nobreak >nul & start http://127.0.0.1:8000/phase1"
.venv\Scripts\python.exe -m dashboard --port 8000
pause
