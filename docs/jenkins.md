# CI/CD with Jenkins

Jenkins is created and configured **automatically** by `terraform apply` (see [deployment.md](deployment.md)). You do not install or click anything: the server boots, configures itself from `jenkins/casc.yaml`, runs the first build and then builds and deploys on every push to GitHub.

## The pipeline (`Jenkinsfile`)

| Stage | What happens | Blocks the build? |
|---|---|---|
| Checkout | Clone the repo, tag images `<commit>-<build number>` | — |
| Test | `ruff` + `pytest` (19 offline tests) | Yes |
| Security scans (parallel) | gitleaks (secrets), pip-audit (dependencies), Trivy (Dockerfiles, Terraform, Kubernetes) | Report only* |
| Validate IaC | `terraform fmt/validate`, `kubectl kustomize`, `docker compose config` | Yes |
| Build images | `socpilot-app` (engine), `socpilot-web` (dashboard/website) | Yes |
| Scan images | Trivy image scan for fixable CRITICAL CVEs | Report only* |
| Smoke test | Start both containers, call `/healthz` | Yes |
| Push to ECR | Immutable tags in `socpilot/app` and `socpilot/web` | Yes |
| Approve deploy | Optional manual click (`REQUIRE_APPROVAL`) | — |
| Deploy to EKS | Wait for Terraform's bootstrap, `kustomize edit set image`, `kubectl apply -k`, restrict dashboard load balancer to trusted IPs, wait for rollout — **automatic rollback** if it fails | Yes |
| Verify | Wait for load balancers, call `/healthz` on both, send a test alert, print the URLs | Yes |

\*Findings turn the stage yellow but the build continues. Tick **STRICT_SECURITY** in *Build with Parameters* to make findings fail the build.

## How a push triggers it
`jenkins/casc.yaml` defines the job with two triggers: a GitHub push hook and polling every 2 minutes. Polling works with no extra setup (Jenkins reaches out to GitHub). For instant builds add the webhook URL printed by `terraform output github_webhook_url` to your repository (Settings → Webhooks → content type JSON → push events).

## Build parameters
| Parameter | Default | Meaning |
|---|---|---|
| `DEPLOY` | on | Push images and deploy; turn off for a test-only run |
| `REQUIRE_APPROVAL` | off | Pause before deploying until someone clicks **Deploy** |
| `STRICT_SECURITY` | off | Fail on scan findings |

## Credentials
- **AWS:** the Jenkins EC2 instance role (created by Terraform) lets it push to ECR and deploy to the cluster. No keys exist anywhere.
- **Jenkins login:** `admin` / `terraform output -raw jenkins_admin_password`.
- **GitHub:** only needed for a private repository (`github_token` variable).

## Try it locally (without AWS)
```bash
cd jenkins && docker compose up -d --build     # http://localhost:8081, login admin / admin
```
The test, scan, build and smoke-test stages run; set `DEPLOY` off in *Build with Parameters* because there is no AWS account behind it.

## Troubleshooting
| Symptom | Fix |
|---|---|
| `docker: permission denied` | The Jenkins container must run as root with the Docker socket mounted (the provided compose file does) |
| First run slow | It installs CPU PyTorch and builds the engine image once; later runs reuse the cache |
| `error: You must be logged in to the server` | Jenkins' role has no cluster access; re-run `terraform apply` (it creates the EKS access entry) |
| `tag invalid: The image tag ... already exists` | ECR tags are immutable; each build has a new tag, so this means the same build was retried — start a new build |
| Deploy stage waits a long time | On the first run it waits for Terraform's cluster bootstrap and for images to be pulled onto the nodes |
| A scan stage is yellow | Findings were reported; open the stage log. Add accepted items to `.trivyignore` |
