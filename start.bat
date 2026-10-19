@echo off
echo Starting MyTRE Backend...

if not exist ".env" (
    echo ERROR: .env file not found.
    echo Copy .env.example to .env and fill in MYTRE_ALERTS_KEY
    pause
    exit /b 1
)

pip install -r requirements.txt --quiet
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
