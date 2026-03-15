@echo off
echo Starting Church Attendance API...

REM Check if Go is installed
go version >nul 2>&1
if errorlevel 1 (
    echo Go is not installed. Please install Go first.
    exit /b 1
)

REM Load environment variables
if exist .env (
    echo Loading environment variables...
    for /f "tokens=*" %%a in (.env) do set %%a
)

REM Install dependencies
echo Installing dependencies...
go mod download
go mod tidy

REM Run database migrations
echo Running database migrations...
psql -h %DB_HOST% -p %DB_PORT% -U %DB_USER% -d %DB_NAME% -f scripts/migrate.sql

REM Build the application
echo Building application...
go build -o bin/server.exe cmd/server/main.go

REM Run the application
echo Starting server on port %SERVER_PORT%...
bin/server.exe