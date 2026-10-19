#!/bin/bash
echo "Starting MyTRE Backend..."

if [ ! -f ".env" ]; then
    echo "ERROR: .env file not found."
    echo "Copy .env.example to .env and fill in MYTRE_ALERTS_KEY"
    exit 1
fi

pip install -r requirements.txt --quiet
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
