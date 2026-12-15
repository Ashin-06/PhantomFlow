@echo off
rem Starts the services, the API and the dashboard, without the pipeline or capture.
rem First follow docs/setup.md: install requirements.txt and fill in .env.
cd /d "%~dp0"
if not exist .env (
    echo Copy .env.example to .env and fill it in first. See docs\setup.md.
    pause
    exit /b 1
)
docker compose --env-file .env -f docker/docker-compose.yml up -d
if errorlevel 1 (
    echo The services did not start. Is Docker running?
    pause
    exit /b 1
)
echo.
echo Starting the API and the dashboard only.
echo Dashboard: http://127.0.0.1:8000/dashboard/index.html
echo Press Ctrl+C to stop.
echo.
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
pause
