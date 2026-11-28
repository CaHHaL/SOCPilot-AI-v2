# SOCPilot AI

An autonomous junior SOC analyst. Install a lightweight agent (or point your SIEM at it), and every
alert is investigated automatically — IoCs extracted, threat intel checked, MITRE ATT&CK mapped,
incident report written — and shown in a live dashboard.

```
 monitored hosts ──► webhook server ──► LangGraph investigation ──► reports ──► dashboard + website
 (agent / Wazuh)     (FastAPI :8000)     (memory · RAG · tools · LLM)  (MD+JSON)   (FastAPI :8080)
                                                  │
                                              ChromaDB (vector memory)
```

## Quick start (Docker Compose, ~5 minutes)

```bash
cp .example.env .env        # set GROQ_API_KEY, WAZUH_WEBHOOK_TOKEN, DASHBOARD_PASSWORD
docker compose up -d --build
```

| URL | What |
|---|---|
| http://localhost:8080 | Product website |
| http://localhost:8080/setup | Step-by-step setup guide (generates your agent install commands) |
| http://localhost:8080/dashboard | Live dashboard |
| http://localhost:8000/docs | Webhook API |

Send a test alert, then watch it appear in the dashboard (~30 s):

```bash
python agent/socpilot_agent.py --server http://localhost:8000 --token <your token> --test
```

No Groq key? It still works — SOCPilot falls back to rule-based reasoning and mock threat-intel data.

## What's in the box

| Path | Purpose |
|---|---|
| `socpilot/` | The agent: LangGraph workflow, tools, memory, RAG, reporting |
| `siem_server.py`, `integrations/` | Webhook server + SIEM adapters (`wazuh`, `generic`; add more in one file) |
| `agent/socpilot_agent.py` | Single-file log-forwarding agent for monitored hosts (stdlib only) |
| `dashboard/`, `site/` | Dashboard API/UI, product website and setup guide |
| `docker/`, `docker-compose.yml` | Container images and the one-command local stack |
| `terraform/` | AWS: VPC, EKS, EFS, ECR, Jenkins IAM role |
| `k8s/` | Kubernetes manifests (replicas, autoscaling, probes, hardening) |
| `Jenkinsfile`, `jenkins/` | CI/CD pipeline (test, DevSecOps scans, build, deploy) and a ready-to-run Jenkins server |
| `tests/` | Offline tests used by CI |

## Deploy to AWS

See **[docs/deployment.md](docs/deployment.md)** (and [docs/jenkins.md](docs/jenkins.md) for the CI/CD server) — Terraform builds the network and cluster, Jenkins
ships images on every version tag.

## DevOps decisions — what is used, and why

| Tool | Used? | Reason |
|---|---|---|
| Docker + Compose | ✅ | Reproducible runtime (PyTorch/Chroma are painful to install by hand); one-command local stack |
| Jenkins | ✅ | One pipeline (`Jenkinsfile`): tests, security scans, image build, ECR push, approval gate, EKS deploy. Self-hosted, so scans and deploy credentials stay in your network |
| DevSecOps (gitleaks, pip-audit, Trivy) | ✅ | A security product must not leak keys or ship known-vulnerable images |
| Terraform | ✅ | VPC + EKS + EFS + ECR is ~15 interdependent resources; code beats clicking |
| AWS VPC | ✅ | Workers in private subnets; only load balancers are public |
| Kubernetes (EKS) | ✅ | Replicas for the webhook receiver (alert bursts), autoscaling, rolling updates, self-healing |
| GitHub Actions | ❌ | Replaced by Jenkins (one CI system is enough) |
| Helm, service mesh, Argo CD | ❌ | Three workloads don't need them. Revisit if you add environments or teams |
| Ingress controller / ALB | ❌ | Plain `LoadBalancer` services keep the cluster dependency-free; add an ALB + WAF later for TLS/WAF |

## Run without Docker (development)

```bash
pip install -r requirements-dev.txt
cp .example.env .env && python setup_rag.py
python main.py --file test_alert.txt                  # one investigation from the CLI
uvicorn siem_server:app --port 8000                   # webhook server
uvicorn dashboard.api_server:app --port 8080          # dashboard + website
pytest tests -q
```

## Documentation

| Document | Read it to |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | Start SOCPilot, connect machines, use the dashboard, troubleshoot |
| [docs/deployment.md](docs/deployment.md) | Deploy to AWS with Terraform and Kubernetes |
| [docs/jenkins.md](docs/jenkins.md) | Set up and use the CI/CD pipeline |
| [docs/wazuh_setup.md](docs/wazuh_setup.md) | Connect a Wazuh manager |
| [project_documentation.md](project_documentation.md) | Overview, design decisions and viva talking points |
| [docs/report/](docs/report/) | Project report (Word and PDF) |

More background: [docs/full-reference.md](docs/full-reference.md) (original deep-dive),
[docs/wazuh_setup.md](docs/wazuh_setup.md) (Wazuh integration).
