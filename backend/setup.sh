#!/usr/bin/env bash
# setup.sh — run this once to install everything
# Usage:  bash setup.sh

set -e

echo "==> Installing Python dependencies …"
pip install -r requirements.txt

echo ""
echo "==> Downloading spaCy model (en_core_web_lg ~780 MB) …"
python -m spacy download en_core_web_lg

echo ""
echo "==> Running engine test …"
python test_engine.py

echo ""
echo "========================================"
echo "  Setup complete!"
echo "  Start the server:  uvicorn main:app --host 127.0.0.1 --port 8000 --reload"
echo "  API docs:          http://127.0.0.1:8000/docs"
echo "========================================"
