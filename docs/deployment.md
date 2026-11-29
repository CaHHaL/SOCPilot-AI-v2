# Deploying SOCPilot to AWS (one Terraform command)

> Everything below is created by `terraform apply` and removed by `terraform destroy`.
> The pipeline and infrastructure code are validated (`terraform validate`/`plan`, Groovy syntax, manifest rendering);
> run them once and read the Jenkins log if something needs adjusting for your account.

**What you get**

```
You ── terraform apply ─► VPC · EKS cluster · EFS · ECR · Jenkins server (EC2) · namespace · storage · secrets
GitHub ── push ─► Jenkins ─► test ► scan ► build ► scan ► push to ECR ► deploy to EKS ► health check
Internet ─► Load balancer :80   ─► dashboard + website (2 pods)
Internet ─► Load balancer :8000 ─► webhook server (2–6 pods, autoscaled) ─► ChromaDB (EBS) · reports (EFS)
```

Cost while running is roughly USD 0.35/hour (EKS control plane, 2 × t3.large nodes, Jenkins t3.large, NAT gateway, 2 load balancers) — `terraform destroy` stops it.

## Prerequisites (you already have them)
AWS CLI logged in (`aws sts get-caller-identity` works), Terraform ≥ 1.6, Git. Nothing else — Docker and kubectl run on the Jenkins server.

## 1. Put the code on GitHub
Jenkins clones the repository, so the code must be pushed first:

```bash
git push origin main
```
Using a different repository or a private one? Set `repo_url` (and `github_token` for private repos) — see `terraform/terraform.tfvars.example`.

## 2. Create everything
```bash
cd terraform
terraform init
terraform apply          # type "yes"; takes about 20 minutes
```
No variables are required. Terraform detects your public IP and allows only that address to reach Jenkins, the Kubernetes API and the dashboard. Optional: `-var groq_api_key=gsk_...` for real LLM reasoning in the deployed app.

When it finishes, Terraform prints the Jenkins URL. The Jenkins server boots, builds itself and **starts the first pipeline run on its own** (allow ~5 minutes for Jenkins to come up and ~15 minutes for the first build, which compiles the PyTorch image).

```bash
terraform output jenkins_url
terraform output -raw jenkins_admin_password     # login: admin
```

## 3. Watch the pipeline and open the product
Open the Jenkins URL, log in, open the **socpilot** job. The stages are: Checkout → Test → Security scans → Validate IaC → Build images → Scan images → Smoke test → Push to ECR → Deploy to EKS → Verify. The last lines of the build log print:

```
 Website    : http://<load-balancer>/
 Dashboard  : http://<load-balancer>/dashboard   (user admin)
 Setup guide: http://<load-balancer>/setup
 Webhook    : http://<load-balancer>:8000
```
Dashboard password: `terraform output -raw dashboard_password`. Webhook token: `terraform output -raw webhook_token`. A test alert is sent automatically, so the dashboard already shows a report.

## 4. Push → build → deploy
Change anything, then:

```bash
git add -A && git commit -m "change" && git push
```
Jenkins notices the push within 2 minutes (it polls GitHub) and runs the whole pipeline; the new version is rolled out with zero downtime and rolled back automatically if the rollout fails. For instant builds add the webhook shown by `terraform output github_webhook_url` in GitHub → Settings → Webhooks (content type JSON, push events).

## 5. Show the cluster (optional)
```bash
$(terraform output -raw configure_kubectl)
kubectl -n socpilot get pods,svc,hpa
kubectl -n socpilot scale deploy/siem-server --replicas=4
kubectl -n socpilot rollout undo deploy/dashboard
```

## 6. Remove everything
```bash
terraform destroy        # type "yes"; about 15 minutes
```
Terraform deletes the namespace first (which removes the load balancers and volumes Jenkins created), then the cluster, network and registry. If your public IP changed since the apply, run `terraform apply` once first so Terraform can reach the cluster.

## How the pieces fit
| Component | Created by | Notes |
|---|---|---|
| VPC, subnets, NAT | `terraform/main.tf` | Nodes in private subnets, load balancers public |
| EKS cluster + nodes | `terraform/main.tf` | Kubernetes 1.31, 2 × t3.large, EBS and EFS CSI drivers |
| EFS (reports), ECR (images) | `terraform/main.tf` | ECR tags are immutable; repos are force-deleted on destroy |
| Jenkins server | `terraform/jenkins.tf` | EC2 + Elastic IP; instance role, no AWS keys |
| Jenkins configuration | `jenkins/casc.yaml` | Admin user, the `socpilot` job, GitHub trigger and polling |
| Namespace, storage classes, secrets | `terraform/k8s_bootstrap.tf` | Random webhook token and dashboard password |
| Application | `k8s/` via the `Jenkinsfile` | Deployed by Jenkins on every push |

## Troubleshooting
| Symptom | Fix |
|---|---|
| Jenkins URL not reachable | Wait ~5 minutes after apply; check `/var/log/jenkins-bootstrap.log` via the AWS console → EC2 → Connect → Session Manager. Your IP must match the one detected at apply time |
| First pipeline run failed | Open it in Jenkins → Console Output; fix and click **Build with Parameters**, or push again |
| Security stage shows yellow | Findings are reported but not blocking; tick `STRICT_SECURITY` to make them fail the build |
| Dashboard unreachable | The load balancer allows only your IP and the Jenkins server; add networks with `extra_cidrs` and re-run `terraform apply`, then push |
| `terraform destroy` slow or stuck on the namespace | Load balancers take several minutes to delete; wait, then re-run destroy |
