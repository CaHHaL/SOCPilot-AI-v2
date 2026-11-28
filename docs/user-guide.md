# SOCPilot AI — User Guide

How to start SOCPilot, connect machines, read the dashboard and fix common problems.
For AWS deployment see [deployment.md](deployment.md); for the CI/CD server see [jenkins.md](jenkins.md).

## 1. What SOCPilot does

You send it a security alert; it returns a finished investigation report. Nothing has to be started by hand:

```
monitored host ──► webhook server ──► AI investigation ──► report files ──► dashboard
 (agent / Wazuh)      :8000             (about 15–30 s)       (MD + JSON)       :8080
```

## 2. Start it

```bash
cp .example.env .env          # then edit .env (see section 7)
docker compose up -d --build
```

| Address | What you get |
|---|---|
| http://localhost:8080 | Product website |
| http://localhost:8080/setup | Setup guide (generates agent commands) |
| http://localhost:8080/dashboard | Dashboard |
| http://localhost:8000/docs | Webhook API documentation |

Stop with `docker compose down`. Your reports and memory stay in Docker volumes; `docker compose down -v` deletes them.

## 3. Send your first alert

Replace `TOKEN` with the `WAZUH_WEBHOOK_TOKEN` from `.env` (leave the header out if you left the token empty):

```bash
curl -X POST http://localhost:8000/webhook/generic \
  -H "Content-Type: application/json" -H "Authorization: Bearer TOKEN" \
  -d '{"host":"web-01","level":10,"title":"SSH brute force","message":"Failed password for root from 185.220.101.34 port 4444 ssh2"}'
```

You get `202 accepted` and a `thread_id`. After about 15–30 seconds the report appears in the dashboard and the bell icon lights up.

## 4. Connect real machines

### Option A — SOCPilot agent (simple, log files)
Open **http://your-server:8080/setup**, enter your server URL and token, and copy the commands for Linux, macOS or Windows. The agent is one Python file with no dependencies; it watches log files and sends suspicious lines.

```bash
python3 socpilot_agent.py --server http://SERVER:8000 --token TOKEN --test     # connection test
python3 socpilot_agent.py --server http://SERVER:8000 --token TOKEN \
        --watch /var/log/auth.log --watch /var/log/syslog                        # run
```

Useful options: `--dry-run` (print matches, send nothing), `--from-start` (also process existing log content), `--host NAME` (override the reported hostname). It detects 13 patterns (SSH brute force, root logins, encoded PowerShell, certutil/regsvr32 abuse, credential dumping, reverse shells, Log4Shell and others) and escalates bursts of 5+ matches in 60 seconds.

### Option B — Wazuh (full endpoint coverage)
Use Wazuh for the Windows Event Log, file-integrity monitoring and vulnerability data. Follow [wazuh_setup.md](wazuh_setup.md).

## 5. Using the dashboard

| Page | Use it to |
|---|---|
| **Overview** | See totals, severity split, escalations, average risk, trend, top ATT&CK techniques and threat-intel verdicts |
| **Reports** | Search by ID, summary, indicator or hostname; filter by severity or *Escalate*; sort; open any report |
| **Report detail** | Read the summary, risk and confidence, and the tabs *IoCs*, *MITRE ATT&CK*, *Sigma Rules*, *Threat Intel*, *Reasoning*; download the JSON or Markdown file |
| **Statistics** | Risk over time, severity breakdown, top tactics, false-positive likelihood, summary table |
| **Install an agent** | Opens the setup guide |

New reports stream in live. If you set `DASHBOARD_PASSWORD`, the browser asks for a login (user `admin` unless you set `DASHBOARD_USER`).

### Reading a report
- **Risk score 0–100 → severity:** LOW, MEDIUM, HIGH, CRITICAL. *Escalation required* means a senior analyst should look.
- **Confidence** is lower when a tool failed or no LLM key is set.
- **IoCs** are the indicators found in the alert (IPs, hashes, domains, URLs, CVEs, processes, hosts).
- **MITRE ATT&CK / Sigma** show which attack techniques and detection rules matched.
- **Recommended actions** are suggestions; SOCPilot never changes anything on your systems.

## 6. Offline mode vs full mode

| Setting | Behaviour |
|---|---|
| No `GROQ_API_KEY` | Offline mode: regex extraction and rule-based scoring. The dashboard says "LLM reasoning unavailable". Works, but reports are simpler. |
| `GROQ_API_KEY` set | LLM extraction and written reasoning. |
| No AbuseIPDB / VirusTotal / NVD keys | Those lookups return mock data instead of real verdicts. |

## 7. Configuration (`.env`)

| Variable | Meaning | Default |
|---|---|---|
| `GROQ_API_KEY` | LLM access (free key at console.groq.com) | empty |
| `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `NVD_API_KEY` | Threat-intel lookups | empty |
| `WAZUH_WEBHOOK_TOKEN` | Bearer token required on `/webhook/*`. **Set it.** Generate with `openssl rand -hex 24` | empty (open) |
| `WAZUH_MIN_ALERT_LEVEL` | Alerts below this level (1–15) are skipped: 5 medium+, 8 high+, 12 critical | 5 |
| `DASHBOARD_USER`, `DASHBOARD_PASSWORD` | Login for the report API | `admin` / empty |
| `LOG_LEVEL` | DEBUG, INFO, WARNING, ERROR | INFO |

After changing `.env`: `docker compose up -d` (recreates the containers).

## 8. Running without Docker

```bash
pip install -r requirements.txt
cp .example.env .env && python setup_rag.py                 # one-time knowledge-base load
python main.py --file test_alert.txt                        # one investigation from the CLI
uvicorn siem_server:app --port 8000                         # webhook server
uvicorn dashboard.api_server:app --port 8080                # dashboard + website
```

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `401 Invalid webhook token` | Token differs from `.env` | Use the exact `WAZUH_WEBHOOK_TOKEN`; restart after editing `.env` |
| `200 skipped` | Alert level below `WAZUH_MIN_ALERT_LEVEL` | Lower the threshold or send a higher `level` |
| `404` on `/webhook/xyz` | Unknown SIEM name | Use `wazuh` or `generic` (`GET /siems` lists them) |
| `422` on `/webhook/generic` | Payload has no `message` or `title` | Add one of them |
| Agent: connection failed | Wrong address or firewall | Use the server's real address, not `localhost`; open port 8000 |
| Dashboard empty | No investigation finished yet | Run the test alert; `docker compose logs -f siem-server` |
| Dashboard login loop | Wrong password | Check `DASHBOARD_USER` / `DASHBOARD_PASSWORD` in `.env` |
| Reports very generic | No Groq key | Set `GROQ_API_KEY` (section 6) |
| `.env not found` on `docker compose up` | File not created | `cp .example.env .env` |
| First build is slow | PyTorch and the embedding model are downloaded once | Wait; later builds use the cache |
| Port already in use | 8000 or 8080 taken | Stop the other program or change the port mapping in `docker-compose.yml` |

Logs: `docker compose logs -f siem-server` (investigations, each tagged with its `thread_id`) and `docker compose logs dashboard`.

## 10. Good practice
- Always set `WAZUH_WEBHOOK_TOKEN` and `DASHBOARD_PASSWORD` before exposing the server beyond your laptop.
- Use HTTPS (a reverse proxy or a load balancer with a certificate) on any shared network.
- Treat reports as sensitive: they contain hostnames, usernames and IP addresses.
