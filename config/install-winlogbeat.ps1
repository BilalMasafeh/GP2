# Quantum EDR — Winlogbeat Installation Script
# Run as Administrator

$WinlogbeatPath = "C:\Program Files\Winlogbeat"
$ServiceName = "winlogbeat"

Write-Host "=== Quantum EDR — Winlogbeat Installer ===" -ForegroundColor Cyan

# Check admin rights
if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: Run this script as Administrator!" -ForegroundColor Red
    exit 1
}

# Check if Winlogbeat exists
if (!(Test-Path "$WinlogbeatPath\winlogbeat.exe")) {
    Write-Host "ERROR: winlogbeat.exe not found at $WinlogbeatPath" -ForegroundColor Red
    Write-Host "Download from: https://www.elastic.co/downloads/beats/winlogbeat" -ForegroundColor Yellow
    exit 1
}

# Copy our config
Write-Host "Copying EDR winlogbeat.yml..." -ForegroundColor Yellow
Copy-Item -Path ".\config\winlogbeat.yml" -Destination "$WinlogbeatPath\winlogbeat.yml" -Force

# Install as service
Write-Host "Installing Winlogbeat service..." -ForegroundColor Yellow
& "$WinlogbeatPath\install-service-winlogbeat.ps1"

# Start service
Write-Host "Starting Winlogbeat service..." -ForegroundColor Yellow
Start-Service $ServiceName

# Verify
$status = (Get-Service $ServiceName).Status
if ($status -eq "Running") {
    Write-Host "SUCCESS: Winlogbeat is running!" -ForegroundColor Green
} else {
    Write-Host "WARNING: Winlogbeat status is $status" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Winlogbeat will forward Sysmon events to Logstash at localhost:5044" -ForegroundColor Cyan
Write-Host "Make sure ELK Stack is running: docker-compose -f elk/docker-compose.yml up -d" -ForegroundColor Cyan
