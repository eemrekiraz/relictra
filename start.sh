#!/bin/sh
# Linux and macOS counterpart of start.bat
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || python3 -m venv .venv
if ! cmp -s backend/requirements.txt .venv/installed.txt; then
  .venv/bin/python -m pip install --disable-pip-version-check -q -r backend/requirements.txt
  cp backend/requirements.txt .venv/installed.txt
fi
cd backend
exec ../.venv/bin/python -m relictra --open
