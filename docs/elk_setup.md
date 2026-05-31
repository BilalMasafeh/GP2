# ELK Stack Setup Guide

## Overview

The Quantum EDR pipeline uses Docker Compose to run Elasticsearch + Logstash + Kibana,
plus Winlogbeat on the Windows endpoint to ship Sysmon events to Logstash.

```
Windows Endpoint                    Linux/Docker Server
─────────────────────────────────   ──────────────────────────────
Sysmon → Windows Event Log          Logstash (5044)
         ↓                                ↓
      Winlogbeat ──────────────────→ Elasticsearch (9200)
                                          ↓
                                     Kibana (5601)
                                          ↓
                                    Flask API (5000)
                                          ↓
                                    Desktop App
```

---

## Step 1 — Start ELK Stack (Docker)

```bash
# Install Docker Desktop (Windows/Mac) or Docker Engine (Linux)
# Then from the project root:

docker-compose -f elk/docker-compose.yml up -d

# Wait for health checks to pass (~30 seconds)
docker-compose -f elk/docker-compose.yml ps

# Verify Elasticsearch is up
curl http://localhost:9200/_cluster/health
```

Kibana is available at http://localhost:5601 — use it to browse the `sysmon-edr-*` index.

---

## Step 2 — Install Sysmon (Windows endpoint)

```powershell
# Download Sysmon from Sysinternals
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath Sysmon

# Install with the Quantum EDR SwiftOnSecurity-based config
.\Sysmon\Sysmon64.exe -accepteula -i config\sysmon-config.xml

# Verify Sysmon is running
sc query sysmon64
```

---

## Step 3 — Install Winlogbeat (Windows endpoint)

```powershell
# Download Winlogbeat 8.11 from elastic.co/downloads/beats/winlogbeat
# Extract to C:\Program Files\Winlogbeat

# Run the Quantum EDR installer (as Administrator)
powershell -ExecutionPolicy Bypass -File config\install-winlogbeat.ps1
```

Winlogbeat forwards Sysmon events to Logstash at `localhost:5044`.
If Logstash is on a remote host, edit `config/winlogbeat.yml` and update `output.logstash.hosts`.

---

## Step 4 — Start the Flask API

```bash
# From the project root on the server running ELK
python backend/app.py
```

The API starts on port 5000. Health check: http://localhost:5000/api/health

---

## Step 5 — Start the Desktop App

```bash
# Demo mode (no ELK or API needed)
python desktop_app/main.py --demo

# Live mode (connects to Flask API → Elasticsearch)
python desktop_app/main.py
```

The dashboard defaults to **API Mode** — it polls `http://127.0.0.1:5000/api/alerts`.
Switch to **Direct Mode** in Settings if you want to bypass the API.

---

## Step 6 — Verify the Pipeline

```bash
# Check ES index exists
curl http://localhost:9200/sysmon-edr-*/_count

# Check Logstash is receiving events
docker-compose -f elk/docker-compose.yml logs logstash -f

# Check Flask API health
curl http://localhost:5000/api/health

# Check recent alerts
curl http://localhost:5000/api/alerts?since=60
```

---

## Kibana Setup (optional)

1. Open http://localhost:5601
2. Go to **Stack Management → Index Patterns**
3. Create pattern: `sysmon-edr-*` with time field `@timestamp`
4. Go to **Discover** to browse events

---

## Index Template

Apply the EDR-optimized mapping to Elasticsearch:

```bash
curl -X PUT "localhost:9200/_index_template/quantum-edr-sysmon" \
  -H "Content-Type: application/json" \
  -d '{
    "index_patterns": ["sysmon-edr-*"],
    "template": {
      "settings": { "number_of_shards": 1, "refresh_interval": "1s" },
      "mappings": {
        "properties": {
          "@timestamp":      {"type": "date"},
          "event_type":      {"type": "keyword"},
          "sysmon_event_id": {"type": "keyword"},
          "process_image":   {"type": "keyword"},
          "process_name":    {"type": "keyword"},
          "command_line":    {"type": "text"},
          "dest_ip":         {"type": "ip"},
          "dest_port":       {"type": "integer"},
          "edr_score":       {"type": "float"},
          "edr_severity":    {"type": "keyword"}
        }
      }
    }
  }'
```
