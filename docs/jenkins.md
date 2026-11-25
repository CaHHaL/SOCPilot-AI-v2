# CI/CD with Jenkins

> Status: the `Jenkinsfile`, `jenkins/Dockerfile` and compose file are written and the compose file parses,
> but the Jenkins image and pipeline have **not been run** by the author yet. Expect small fixes on first run.

## What the pipeline does (`Jenkinsfile`)

| Stage | Runs on | What |
|---|---|---|
| Test | every commit | `ruff` + `pytest` (offline, no LLM calls) |
| Security scans | every commit | gitleaks (secrets), pip-audit (dependencies), Trivy (Dockerfile / Terraform / K8s misconfig) — in parallel |
| Validate IaC | every commit | `terraform fmt/validate`, `kubectl kustomize`, `docker compose config` |
| Build images | every commit | `socpilot-app`, `socpilot-web` |
| Scan images | every commit | Trivy fails the build on a fixable CRITICAL CVE |
| Smoke test | every commit | containers start and answer `/healthz` |
| Push to ECR | **version tags only** (`v1.2.3`) | tags and pushes both images |
| Approve | version tags only | a human clicks **Deploy** in Jenkins |
| Deploy to EKS | version tags only | `kustomize edit set image` → `kubectl apply -k` → wait for rollout |

## 1. Start Jenkins
Locally (to try it) or on an EC2 instance (for real use):
```bash
cd jenkins
docker compose up -d --build
docker compose exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
```
Open http://localhost:8081, paste the password, choose **Select plugins to install → None** (the needed
plugins are already baked in), and create an admin user.

> The container mounts the host's Docker socket so the pipeline can build images. That is root-equivalent on
> the host, so run Jenkins on a dedicated build machine, not on a machine that holds other things you care about.

## 2. Give Jenkins AWS access (only needed for the ECR/EKS stages)
**Recommended — EC2 instance profile (no stored keys).** `terraform apply` already created it
(`terraform output jenkins_instance_profile`). Launch the Jenkins EC2 instance (t3.medium, 30 GB disk,
Docker installed) with that profile attached. Nothing else to configure.

**Lab alternative — static keys.** Create an IAM user limited to ECR push and `eks:DescribeCluster`, add it in
Jenkins → Credentials as *Username with password* with ID `aws-creds` (username = access key id,
password = secret key), and tick **USE_STATIC_AWS_KEYS** when running the job. You must also grant that
IAM user access to the EKS cluster (an EKS access entry).

## 3. Create the job
1. Jenkins → **New Item → Multibranch Pipeline**, name `socpilot`.
2. **Branch Sources → Git** (or GitHub) → your repository URL (+ credentials if private).
3. **Behaviours** → add **Discover tags**.
4. Save. Jenkins scans the repo and builds each branch; it also polls every 5 minutes, so no public webhook is needed
   (add a webhook later for instant builds).

## 4. Ship a release
```bash
git tag v0.1.0 && git push origin v0.1.0
```
Jenkins builds the tag, pushes to ECR, pauses at **Approve production deploy** (click *Deploy* in the stage view),
then rolls out to EKS. The first AWS-side setup (cluster, secrets, storage classes) is in [deployment.md](deployment.md).

## Troubleshooting
| Symptom | Fix |
|---|---|
| `docker: permission denied` | Jenkins container must run as root with the socket mounted (the provided compose file does) |
| Test stage slow the first time | It installs PyTorch (CPU) once; the venv is cached in `$JENKINS_HOME/venvs` afterwards |
| `no basic auth credentials` on push | The `aws ecr get-login-password` step failed — check the instance profile / `aws-creds` |
| `error: You must be logged in to the server` | The Jenkins role has no EKS access entry; re-run `terraform apply` (creates it) |
| Trivy fails on a CVE with no fix | Add its ID to `.trivyignore` with a reason, or wait for the upstream fix |
