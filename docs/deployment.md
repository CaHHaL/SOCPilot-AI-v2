# Deploying SOCPilot to AWS (Terraform + EKS)

> Status: the Terraform validates (`terraform validate`) and the manifests render, but this path has
> **not been applied to a live AWS account** by the author. Expect to tweak things on first run, and
> run `terraform plan` before `apply`.

**What you get:** a VPC with private worker subnets, an EKS cluster (2 nodes), an encrypted EFS
filesystem for shared reports, ECR repositories, and a keyless GitHub Actions role.
**Cost (us-east-1, approx.):** EKS control plane ~$73/mo + 2× t3.large ~$120/mo + NAT ~$32/mo + 2 load
balancers ~$32/mo. If that is more than you need, use Docker Compose on a single EC2 instance instead.

```
Internet ─► NLB :80  ─► dashboard   (2 pods, read-only reports) ──┐
Internet ─► NLB :8000 ─► siem-server (2–6 pods, HPA) ─────────────┼─► EFS (reports, shared RWX)
                              └──────► chroma (1 pod, EBS gp3)     │
          ECR ◄── GitHub Actions (OIDC)                            │
          └────────────── all in private subnets of one VPC ───────┘
```

## Prerequisites
AWS account + CLI logged in, Terraform ≥ 1.6, kubectl, Docker, a GitHub repo for this code.

## 1. Create the infrastructure (~15 min)
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set github_repo and admin_cidrs
terraform init
terraform plan
terraform apply
```

## 2. Connect kubectl and create storage classes
```bash
$(terraform output -raw configure_kubectl)
cd ..
sed "s/fs-REPLACE_ME/$(terraform -chdir=terraform output -raw efs_file_system_id)/" \
  k8s/bootstrap/storage.yaml | kubectl apply -f -
```

## 3. Put your secrets in the cluster
```bash
kubectl create namespace socpilot
kubectl -n socpilot create secret generic socpilot-secrets \
  --from-literal=GROQ_API_KEY=gsk_... \
  --from-literal=ABUSEIPDB_API_KEY= --from-literal=VIRUSTOTAL_API_KEY= --from-literal=NVD_API_KEY= \
  --from-literal=WAZUH_WEBHOOK_TOKEN=$(openssl rand -hex 24) \
  --from-literal=DASHBOARD_PASSWORD=$(openssl rand -base64 18)
```
Secrets are never in git. (To manage them declaratively later, look at External Secrets + AWS Secrets Manager.)

## 4. First deployment (images)
Easiest: let CI do it. In GitHub → Settings → Variables add `AWS_ROLE_ARN`
(`terraform output github_actions_role_arn`), then:
```bash
git tag v0.1.0 && git push origin v0.1.0     # builds, scans, pushes to ECR, deploys to EKS
```
Manual alternative (build and push `docker/Dockerfile.app` → `socpilot/app`, `docker/Dockerfile.dashboard`
→ `socpilot/web` in ECR), then:
```bash
cd k8s
kustomize edit set image socpilot-app=<acct>.dkr.ecr.<region>.amazonaws.com/socpilot/app:v0.1.0 \
                         socpilot-web=<acct>.dkr.ecr.<region>.amazonaws.com/socpilot/web:v0.1.0
kubectl apply -k .
```

## 5. Find your URLs
```bash
kubectl -n socpilot get svc dashboard siem-server     # EXTERNAL-IP column
```
Webhook for agents/SIEM: `http://<siem-server EXTERNAL-IP>:8000`. Dashboard: `http://<dashboard EXTERNAL-IP>`.

## 6. Lock down the dashboard (important)
The dashboard Service ships with `loadBalancerSourceRanges: 203.0.113.0/24` (a placeholder nobody can
use). Replace it in `k8s/dashboard.yaml` with your office/VPN CIDR and redeploy. For HTTPS, attach an ACM
certificate with the commented annotations in the same file and point a DNS record at the load balancer.
Also keep `DASHBOARD_PASSWORD` set — it protects the report API with HTTP Basic auth.

## Day-2
| Task | How |
|---|---|
| Release a new version | `git tag vX.Y.Z && git push --tags` |
| Roll back | `kubectl -n socpilot rollout undo deploy/siem-server` |
| Scale manually | `kubectl -n socpilot scale deploy/siem-server --replicas=4` (HPA normally does it) |
| Logs | `kubectl -n socpilot logs deploy/siem-server -f` |
| Add approval gate for prod | GitHub → Settings → Environments → `production` → required reviewers |
| Tear down | `kubectl delete -k k8s` (delete the LoadBalancers first), then `terraform destroy` |

## Known limitations (deliberate, to keep it simple)
- **Reports on disk (EFS).** Fine up to many thousands of reports; move to S3/RDS if you need search at scale.
- **ChromaDB is single-replica.** Its pod restarting briefly pauses *new* investigations from using memory/RAG; EBS keeps the data.
- **Investigations run in-process.** A pod killed mid-investigation loses that one report (the 120 s grace period covers normal rollouts). A queue (SQS) would fix this if alert volume demands it.
- **HTTP by default.** Add an ACM cert (see step 6) before exposing anything beyond a lab.
- **Single NAT gateway.** One AZ's NAT outage affects egress (threat-intel lookups); set `one_nat_gateway_per_az` for production.
