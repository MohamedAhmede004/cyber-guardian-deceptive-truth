@echo off
cd /d %~dp0
if not exist .env copy .env.example .env
if not exist .venv (
  python -m venv .venv
  .venv\Scripts\pip install -r requirements.txt
)
echo Open http://127.0.0.1:5000  (Admin: http://127.0.0.1:5000/admin in a separate browser/incognito)
.venv\Scripts\python app.py
pause
