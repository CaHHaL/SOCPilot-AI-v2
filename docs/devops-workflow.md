# SOCPilot DevOps Architecture — Complete Workflow Guide

This is the single document that explains **what the DevOps setup is, how every part works, what it is for, and what you do with it**.
It covers Docker, Jenkins, Terraform and Kubernetes, with a walkthrough of the code behind each.

Contents: [1 Big picture](#1-the-big-picture) · [2 The two workflows](#2-the-two-workflows) · [3 Docker](#3-docker--packaging) ·
[4 Jenkins](#4-jenkins--the-automation) · [5 Terraform](#5-terraform--the-infrastructure) · [6 Kubernetes](#6-kubernetes--running-it) ·
[7 Security](#7-security-built-in-devsecops) · [8 How to use it](#8-how-to-use-it) · [9 Troubleshooting](#9-troubleshooting) · [10 File map](#10-file-map)

---

## 1. The big picture

**The application** (SOCPilot AI) receives security alerts, investigates them with an AI workflow and shows reports on a dashboard.
**The DevOps setup** is everything that gets that application from a developer's laptop to a running, scaled, secured service on AWS *automatically and repeatably*.

```
                         ┌──────────────────────── YOU ────────────────────────┐
                         │                                                      │
                  git push                                              terraform apply / destroy
                         │                                                      │
                         ▼                                                      ▼
                    ┌─────────┐   polls / webhook   ┌──────────────────────────────────────────────┐
                    │ GitHub  │ ◄────────────────── │  AWS (created entirely by Terraform)         │
                    └─────────┘                     │                                              │
                                                    │  Jenkins server (EC2) ── builds, tests,      │
                                                    │        │   scans, pushes, deploys            │
                                                    │        ▼                                     │
                                                    │  ECR (image registry)                        │
                                                    │        │ pull                                │
                                                    │        ▼                                     │
                                                    │  EKS cluster (Kubernetes) in private subnets │
                                                    │   ├─ siem-server  2–6 pods ◄── load balancer │◄── agents / SIEM (alerts)
                                                    │   ├─ dashboard    2 pods   ◄── load balancer │◄── analyst (browser)
                                                    │   └─ chroma       1 pod + EBS disk           │
                                                    │  EFS (shared reports)                        │
                                                    └──────────────────────────────────────────────┘
```

| Tool | One-line purpose | Where it lives |
|---|---|---|
| **Docker** | Packages the app so it runs identically everywhere | `docker/`, `docker-compose.yml` |
| **Jenkins** | Robot that tests, scans, builds and deploys on every `git push` | `Jenkinsfile`, `jenkins/` |
| **Terraform** | Creates (and deletes) the whole AWS environment from code | `terraform/` |
| **Kubernetes (EKS)** | Runs the containers: replicas, autoscaling, rolling updates, self-healing | `k8s/` |
| **Scanners** (gitleaks, pip-audit, Trivy) | Catch leaked secrets, vulnerable packages and insecure config | inside the `Jenkinsfile` |

**The promise:** `terraform apply` once → the whole platform exists and the first version is deployed; after that, `git push` → the new version is live. `terraform destroy` → everything is gone.

---

## 2. The two workflows

### 2.1 Workflow A — building the environment (you run it once)

```
terraform apply
   ├─ 1. Network     VPC, 2 public + 2 private subnets, NAT gateway, route tables              (~2 min)
   ├─ 2. Registry    2 ECR repositories (app, web) + IAM role for Jenkins                       (seconds)
   ├─ 3. Jenkins     EC2 + Elastic IP boots, installs Docker, clones the repo, starts Jenkins   (starts as soon as 2 is done)
   ├─ 4. Cluster     EKS control plane (~8–10 min) + 2 worker nodes (~3–5 min) + storage drivers
   ├─ 5. Storage     EFS file system + mount points
   └─ 6. Bootstrap   namespace "socpilot", storage classes, secrets (random tokens)
        │
        ▼  Jenkins (already up) has configured itself and started build #1 → see Workflow B
```

Total: about 20 minutes. Everything is printed as outputs (`jenkins_url`, passwords, tokens).

### 2.2 Workflow B — every `git push` (fully automatic)

```
git push ─► GitHub ─► Jenkins notices (webhook, or polls every 2 min)
   1 Checkout        clone, tag images "<commit>-<build number>"
   2 Test            ruff + pytest (19 tests)
   3 Security scans  gitleaks · pip-audit · Trivy config            (in parallel)
   4 Validate IaC    terraform validate · kubectl kustomize · docker compose config
   5 Build images    socpilot-app (engine) + socpilot-web (dashboard/website)
   6 Scan images     Trivy: known vulnerabilities in the images
   7 Smoke test      start both containers, call /healthz
   8 Push to ECR     immutable, traceable tags
   9 Deploy to EKS   wait for bootstrap → kustomize set image → kubectl apply → restrict dashboard to trusted IPs → rolling update
  10 Verify          wait for load balancers → health checks → send a test alert → print the URLs
       └─ if the rollout fails: kubectl rollout undo (previous version stays live) and the build is marked failed
```

A failed stage stops the pipeline, so **a broken change never reaches the cluster**. Findings from the three scanners are reported (stage turns yellow) but do not block by default; tick `STRICT_SECURITY` to make them block.

---

## 3. Docker — packaging

**What it is:** Docker puts the application and everything it needs into an *image*; a running copy is a *container*.
**Why here:** the AI libraries (PyTorch, ChromaDB) are painful to install by hand and differ per machine. With Docker the same image runs on your laptop, in Jenkins and in the cluster.

### 3.1 Two images, two Dockerfiles

| Image | File | Contains | Size/speed |
|---|---|---|---|
| `socpilot-app` (engine) | `docker/Dockerfile.app` | Webhook server + AI workflow + CLI | big (PyTorch), baked embedding model |
| `socpilot-web` | `docker/Dockerfile.dashboard` | Dashboard API, website, setup guide, agent download | tiny, starts in ~1 s |

Splitting them lets the website scale and restart independently from the heavy AI engine.

### 3.2 `docker/Dockerfile.app` — how it works (read top to bottom)

```
FROM python:3.12-slim AS builder          # stage 1: a build workspace (thrown away later)
  python -m venv /opt/venv                #   isolated Python environment
  pip install torch --index-url …/cpu     #   CPU-only PyTorch: ~200 MB instead of ~2.5 GB
  pip install -r requirements.txt         #   all dependencies (version-bounded)
  python -c "SentenceTransformer(...)"    #   download the embedding model NOW so pods never download it at start-up

FROM python:3.12-slim AS runtime          # stage 2: the small final image
  useradd --uid 10001 socpilot            #   non-root user with a fixed ID (Kubernetes relies on it)
  COPY --from=builder /opt/venv …         #   take only the finished environment from stage 1
  COPY socpilot, integrations, *.py       #   the application code
  USER 10001                              #   never run as root
  HEALTHCHECK … /healthz                  #   Docker marks the container unhealthy if the app stops answering
  CMD uvicorn siem_server:app …           #   start the webhook server on port 8000
```

This is a **multi-stage build**: compilers and caches stay in stage 1, so the final image is smaller and has fewer things to attack.
`.dockerignore` keeps tests, docs, infrastructure code, `.env` and data out of the image.

### 3.3 `docker/Dockerfile.dashboard`
Only FastAPI + the dashboard/website/agent files, same non-root user and health check, `CMD uvicorn dashboard.api_server:app` on port 8080.

### 3.4 `docker-compose.yml` — the whole product on one machine

| Service | What it runs | Notes |
|---|---|---|
| `chroma` | ChromaDB server (`chromadb/chroma:1.5.9`) | Own service so several engine replicas can share one database |
| `seed` | `python setup_rag.py` once | Loads the 19-document security knowledge base, then exits |
| `siem-server` | engine image, port 8000 | Writes reports to the `reports` volume; drops all Linux capabilities, `no-new-privileges` |
| `dashboard` | web image, port 8080 | Mounts `reports` **read-only**; read-only root filesystem |

Run it: `cp .example.env .env && docker compose up -d --build` → website/dashboard on `:8080`, webhook on `:8000`.

---

## 4. Jenkins — the automation

**What it is:** a CI/CD server. **CI** (continuous integration) = automatically test and check every change. **CD** (continuous delivery/deployment) = automatically release it.
**Why here:** nobody has to remember to run tests, scan, build or deploy; every push gets exactly the same treatment, and there is a log of every run.
**Key idea in this project:** Jenkins is itself *created and configured by code*, so there is nothing to click.

### 4.1 How Jenkins gets created and configures itself

```
terraform apply
  └─ creates an EC2 instance with a boot script (terraform/templates/jenkins_user_data.sh.tftpl)
        ├─ installs Docker + Docker Compose
        ├─ git clone <your repo>  →  /opt/socpilot
        ├─ writes jenkins/.env   (admin password, repo URL, region, allowed IPs …)
        └─ docker compose up -d --build   (in /opt/socpilot/jenkins)
              └─ builds the Jenkins image from jenkins/Dockerfile
                    └─ on start Jenkins reads jenkins/casc.yaml  →  admin user + the "socpilot" job + triggers
                          └─ the job is queued immediately → build #1 starts by itself
```

### 4.2 `jenkins/` folder

| File | What it does |
|---|---|
| `Dockerfile` | Jenkins base image + **every tool the pipeline needs, at pinned versions**: Docker CLI + Compose, Terraform, kubectl, kustomize, Trivy, gitleaks, AWS CLI, Python. Bakes in the plugins and `casc.yaml`. |
| `plugins.txt` | Jenkins plugins: `configuration-as-code`, `job-dsl` (config from code), `workflow-aggregator` (pipelines), `git`, `github` (push trigger), `pipeline-stage-view`, `timestamper`, … |
| `casc.yaml` | **Jenkins Configuration as Code**: creates the `admin` user (password from an env var), sets `AWS_REGION` / `EKS_CLUSTER_NAME` / `DASHBOARD_ALLOWED_CIDRS` as global variables, and defines the pipeline job `socpilot` that reads the `Jenkinsfile` from GitHub, with triggers `githubPush()` (instant, if you add the webhook) and `scm('H/2 * * * *')` (poll every 2 minutes, works with no setup), then queues the first build. |
| `docker-compose.yml` | Runs Jenkins in a container; mounts the host's Docker socket so the pipeline can build images; passes configuration as environment variables. Locally: `http://localhost:8081` (admin/admin). |

AWS access: the EC2 instance has an **IAM role** (`terraform/jenkins.tf`). Jenkins asks AWS for short-lived credentials automatically — **no access keys are stored anywhere**.

### 4.3 The `Jenkinsfile` — the pipeline as code (walkthrough)

```groovy
pipeline {
  agent any
  options { timeout(90 min), disableConcurrentBuilds(), keep last 15 builds }
  parameters { DEPLOY (true), REQUIRE_APPROVAL (false), STRICT_SECURITY (false) }
  environment { VENV=…, AWS_DEFAULT_REGION=…, CLUSTER=… }     // from Jenkins global variables
```

| Stage | What the code does | Stops the build if… |
|---|---|---|
| **Checkout** | `checkout scm`; `IMAGE_TAG = <short commit sha>-<build number>` | repo unreadable |
| **Test** | creates a cached Python venv, installs CPU PyTorch + `requirements-dev.txt`, runs `ruff` and `pytest` (JUnit report) | a test or lint check fails |
| **Security scans** (parallel) | `gitleaks detect` (secrets in git history), `pip-audit` (vulnerable dependencies), `trivy config` (insecure Dockerfile / Terraform / Kubernetes settings) through the `scan()` helper | only with `STRICT_SECURITY`; otherwise the stage turns yellow |
| **Validate IaC** (parallel) | `terraform fmt -check` + `init -backend=false` + `validate`; `kubectl kustomize k8s`; `docker compose config` | any file is invalid |
| **Build images** | `docker build` for the web and engine images, tagged `${IMAGE_TAG}` | build error |
| **Scan images** | `trivy image` for fixable CRITICAL vulnerabilities | only with `STRICT_SECURITY` |
| **Smoke test** | starts both images, `docker exec … /healthz` until healthy (max 60 s each) | a container never becomes healthy |
| **Push to ECR** | `aws ecr get-login-password \| docker login`, tags `<registry>/socpilot/{app,web}:<tag>`, pushes, saves the registry host | push fails |
| **Approve deploy** | optional `input` step, only when `REQUIRE_APPROVAL` is ticked | approver aborts |
| **Deploy to EKS** | `aws eks update-kubeconfig`; **waits up to 30 min** for Terraform's bootstrap (secret + storage classes); `kustomize edit set image` (inject the new tags); `kubectl apply -k k8s`; `kubectl patch` the dashboard Service so only trusted IPs can reach it; `rollout status` for chroma, siem-server, dashboard — on failure `rollout undo` and `exit 1` | a rollout does not complete |
| **Verify** | waits for both load-balancer hostnames, loops on `/healthz` until both answer, sends a test alert with the agent (`--test`), prints the URLs | an endpoint never becomes healthy |

The helper at the bottom of the file:

```groovy
def scan(String name, String command) {
  int rc = sh(returnStatus: true, script: command)
  if (rc != 0) {
    if (params.STRICT_SECURITY) { error(...) }                       // strict: fail the build
    catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {...} // default: yellow stage, green build
  }
}
```

---

## 5. Terraform — the infrastructure

**What it is:** *Infrastructure as Code*. You describe the cloud resources you want in `.tf` files; `terraform apply` makes AWS match; `terraform destroy` removes it all.
**Why here:** 91 interdependent AWS resources by hand would take hours and could not be repeated reliably. With Terraform it is one command, reviewable in Git, and removable without leftovers.

### 5.1 The files (`terraform/`)

| File | Purpose |
|---|---|
| `versions.tf` | Providers: `aws`, `kubernetes` (talks to the new cluster using your AWS login), `random` (passwords), `http` (detects your public IP). Optional S3 state backend (commented). |
| `variables.tf` | Every setting with a working default: region `ap-south-1`, instance sizes, repo URL/branch, optional Groq/threat-intel keys, optional extra allowed networks. **You can run `apply` with no variables.** |
| `main.tf` | Network, cluster, storage, registry (below) |
| `jenkins.tf` | Jenkins server: IAM role, Elastic IP, security group, EC2 instance, generated passwords |
| `k8s_bootstrap.tf` | Namespace, storage classes, secrets — created *inside* the cluster |
| `outputs.tf` | Jenkins URL, passwords/tokens (marked sensitive), `kubectl` command, ECR URLs |
| `templates/jenkins_user_data.sh.tftpl` | The boot script the Jenkins server runs (section 4.1) |
| `terraform.tfvars.example` | Optional overrides (copy to `terraform.tfvars`, which is git-ignored) |

### 5.2 What `main.tf` builds

| Block | Creates | Why |
|---|---|---|
| `data "http" "my_ip"` | Reads your public IP from `checkip.amazonaws.com` | Only **your IP** may reach Jenkins, the Kubernetes API and the dashboard — nothing to configure |
| `module "vpc"` | VPC `10.20.0.0/16`, 2 public + 2 private subnets, 1 NAT gateway | Workers live in **private** subnets; only load balancers/Jenkins are public. One NAT keeps cost down. |
| `module "eks"` | EKS cluster (Kubernetes 1.31), managed node group of 2–4 `t3.large`, access entry for the Jenkins role, API reachable only from your IP (public) and from Jenkins (private) | The Kubernetes platform |
| `module "ebs_csi_irsa"`, `module "efs_csi_irsa"`, `aws_eks_addon` ×2 | Storage drivers + their IAM roles | Lets Kubernetes create EBS disks and EFS folders on demand |
| `aws_efs_file_system`, mount targets, security group | Encrypted shared file system, reachable only from the worker nodes | The **reports** (many pods write/read the same files) |
| `aws_ecr_repository` ×2, lifecycle policy | Registries `socpilot/app`, `socpilot/web`: immutable tags, scan on push, keep last 15, `force_delete` for clean teardown | Where Jenkins pushes images and the cluster pulls them |

### 5.3 What `jenkins.tf` and `k8s_bootstrap.tf` build

`jenkins.tf`: random admin password → IAM role + instance profile (push to ECR, deploy to the cluster, `eks:DescribeCluster`) → SSM access (shell via the AWS console, no SSH keys) → Elastic IP → security group (port 8080 from your IP only) → the EC2 instance (`t3.large`, 60 GB encrypted disk, IMDSv2 with hop limit 2 so the Jenkins *container* can use the role) → boot script from the template.

`k8s_bootstrap.tf` (uses the `kubernetes` provider): namespace `socpilot` (pod-security labels) → Secret `socpilot-secrets` (your API keys + **randomly generated** webhook token and dashboard password) → StorageClass `efs-sc` (needs the EFS id, which is why Terraform, not Jenkins, creates it) → StorageClass `gp3` (EBS, reclaim policy *Delete* so destroy leaves nothing behind).

### 5.4 Order of creation (dependency graph, simplified)

```
VPC ─► security groups ─┬─► EKS cluster ─► node group ─► CSI add-ons ─► namespace ─► secrets, storage classes
                        │                                  ▲
EFS ─► mount targets ───┘                                  │
ECR + IAM role ─► Jenkins EC2 (starts early, builds in parallel)
```

Terraform works out this order itself from the references between resources. **`terraform destroy` runs the same graph in reverse:** it deletes the namespace first (which removes the load balancers and volumes Jenkins created), then the cluster, the network and the rest.

### 5.5 State
Terraform remembers what it created in `terraform.tfstate` (local, git-ignored). **Do not delete it** before running `destroy`, or Terraform will no longer know what to remove.

---

## 6. Kubernetes — running it

**What it is:** a system that runs containers across several machines, restarts crashed ones, scales them up and down and updates them without downtime.
**Why here:** alerts arrive in bursts (scaling), no single failure may stop reception (replicas), and releases must not drop requests (rolling updates).

| File (`k8s/`) | Objects | Highlights |
|---|---|---|
| `base.yaml` | ConfigMap `socpilot-config`, PVC `reports` | Non-secret settings; the shared reports volume (`efs-sc`, ReadWriteMany) |
| `chroma.yaml` | StatefulSet `chroma` (1 replica) + Service | Own EBS disk; single writer by design |
| `siem-server.yaml` | Deployment (2 replicas) + init container + Service (load balancer :8000) + HPA + PodDisruptionBudget | Init container waits for Chroma and seeds the knowledge base; `startup/readiness/liveness` probes on `/healthz`; `maxUnavailable: 0` rolling updates; 120 s grace period so running investigations finish; **autoscales 2→6 pods at 70 % CPU**; spread across availability zones |
| `dashboard.yaml` | Deployment (2 replicas) + Service (load balancer :80) + PodDisruptionBudget | Reports mounted read-only; read-only root filesystem |
| `kustomization.yaml` | Image placeholders `socpilot-app` / `socpilot-web` | Jenkins runs `kustomize edit set image` so the manifests always point at the freshly built tag |

All pods run as UID 10001, with every Linux capability dropped, no privilege escalation and the runtime-default seccomp profile.
Secrets come from the Secret Terraform created (`envFrom: secretRef`), never from Git.

---

## 7. Security built in (DevSecOps)

| Stage of the chain | Control |
|---|---|
| Code | gitleaks (secrets), pip-audit (dependencies), bounded dependency versions |
| Build | non-root multi-stage images, Trivy image + config scans, immutable ECR tags, scan-on-push |
| Access | your IP only for Jenkins / Kubernetes API / dashboard; webhook protected by a bearer token; dashboard behind a password |
| AWS | private subnets, security groups, encrypted EFS/EBS, Jenkins uses an instance role (no keys), least-privilege IAM |
| Runtime | non-root, capabilities dropped, pod-security labels, read-only mounts where possible |

---

## 8. How to use it

### 8.1 Start everything (once)
```bash
git push origin main                  # Jenkins clones from GitHub, so the code must be there first
cd terraform
terraform init
terraform apply                       # type "yes"; ~20 minutes
terraform output jenkins_url          # open it, log in as "admin"
terraform output -raw jenkins_admin_password
```
Build #1 starts by itself ~5 min later and finishes ~15 min after that. The last lines of its log print the website, dashboard and webhook URLs.
Dashboard password: `terraform output -raw dashboard_password` (user `admin`). Webhook token: `terraform output -raw webhook_token`.

### 8.2 Day to day
```bash
# change anything, then
git add -A && git commit -m "my change" && git push     # Jenkins builds and deploys it within ~2 minutes of the push
```
Watch it in Jenkins → job **socpilot**. For an instant trigger instead of 2-minute polling, add `terraform output github_webhook_url` in GitHub → Settings → Webhooks (content type JSON, push events).
Rebuild without a code change: Jenkins → **Build with Parameters**.

### 8.3 Show it to your faculty (suggested 10-minute demo)
1. **Slide/diagram:** show section 1 or `docs/report/SOCPilot_DevOps_Presentation.pptx`.
2. **Infrastructure as code:** open `terraform/main.tf`, then run `terraform state list` (about 90 resources) and show the AWS console (VPC, EKS, EC2).
3. **Pipeline:** open Jenkins, show the stage view of the last build, open the `Jenkinsfile`.
4. **Push → deploy:** make a small visible change (e.g. edit text in `site/index.html`), push, watch the pipeline run, refresh the website.
5. **Scaling / self-healing:** `aws eks update-kubeconfig …` then `kubectl -n socpilot get pods,hpa`, `kubectl -n socpilot scale deploy/siem-server --replicas=4`, delete a pod and show it come back.
6. **Product:** open the dashboard, show the test report, send an alert with `agent/socpilot_agent.py`.
7. **Clean-up:** `terraform destroy`.

### 8.4 Useful commands
```bash
$(terraform output -raw configure_kubectl)           # point kubectl at the cluster
kubectl -n socpilot get pods,svc,hpa                  # state of the application
kubectl -n socpilot logs deploy/siem-server -f        # live investigations
kubectl -n socpilot rollout undo deploy/dashboard     # manual rollback
terraform output                                      # all addresses and secrets
```

### 8.5 Stop everything (do not forget — it costs money while running)
```bash
cd terraform
terraform destroy                                     # type "yes"; ~15 minutes
```
Running cost is roughly USD 0.40–0.60 per hour (EKS control plane, 3 × t3.large, NAT gateway, 2 load balancers). If your public IP changed since `apply`, run `terraform apply` once first so Terraform can reach the cluster.

---

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Jenkins URL doesn't open | Still booting, or your IP changed | Wait ~5 min; check `/var/log/jenkins-bootstrap.log` (AWS console → EC2 → Connect → Session Manager); re-run `terraform apply` if your IP changed |
| Build #1 slow | First build compiles the PyTorch image | Normal (~15 min); later builds reuse the Docker cache |
| Deploy stage waits long | Waiting for Terraform's bootstrap or for images to pull onto nodes | Normal on the first run (up to ~30 min budget) |
| Scan stage yellow | Scanners found something (reported, not blocking) | Read the stage log; accept known items in `.trivyignore`; tick `STRICT_SECURITY` to enforce |
| `terraform apply` fails on the kubernetes provider | Your IP is not allowed on the cluster API | Run `apply` again (it re-detects your IP) |
| Dashboard unreachable | Load balancer only allows your IP + Jenkins | Add networks with `extra_cidrs` in `terraform.tfvars`, `terraform apply`, then push |
| `destroy` slow / stuck on the namespace | Load balancers take minutes to delete | Wait, then run `destroy` again |
| Pipeline can't push (tag exists) | ECR tags are immutable and the same build was retried | Start a new build |

---

## 10. File map

```
Jenkinsfile                          the pipeline (stages, rollback, verify)
jenkins/                             Jenkins image, plugins, self-configuration (JCasC), compose file
docker/Dockerfile.app                engine image (webhook server + AI workflow)
docker/Dockerfile.dashboard          website/dashboard image
docker-compose.yml                   whole product on one machine
terraform/
  versions.tf  variables.tf          providers and settings
  main.tf                            VPC, EKS, EFS, ECR
  jenkins.tf                         Jenkins server on EC2
  k8s_bootstrap.tf                   namespace, storage classes, secrets
  outputs.tf                         addresses and secrets
  templates/jenkins_user_data.sh.tftpl   boot script of the Jenkins server
k8s/                                 Kubernetes manifests (deployed by Jenkins)
agent/socpilot_agent.py              monitoring agent installed on target machines
tests/                               automated tests run by the pipeline
docs/                                this guide, deployment, Jenkins, user guide, Wazuh, report, presentation
```
