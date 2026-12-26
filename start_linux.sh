#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
[ -f .env ] || cp .env.example .env
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
echo "Open http://127.0.0.1:5000  (Admin: http://127.0.0.1:5000/admin in a separate browser/incognito)"
.venv/bin/python app.py
