output "jenkins_url" {
  description = "Jenkins UI (log in as admin)."
  value       = local.jenkins_url
}

output "jenkins_admin_password" {
  description = "Show with: terraform output -raw jenkins_admin_password"
  value       = random_password.jenkins_admin.result
  sensitive   = true
}

output "github_webhook_url" {
  description = "OPTIONAL: add this as a webhook in GitHub (content type JSON, push events) for instant builds. Without it Jenkins polls GitHub every 2 minutes."
  value       = "${local.jenkins_url}/github-webhook/"
}

output "webhook_token" {
  description = "Bearer token agents must send. Show with: terraform output -raw webhook_token"
  value       = random_password.webhook_token.result
  sensitive   = true
}

output "dashboard_password" {
  description = "Dashboard login (user: admin). Show with: terraform output -raw dashboard_password"
  value       = random_password.dashboard.result
  sensitive   = true
}

output "configure_kubectl" {
  description = "Point kubectl at the new cluster."
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name}"
}

output "find_app_urls" {
  description = "The dashboard and webhook load-balancer addresses exist after the first pipeline run; the Jenkins build log prints them, or run this."
  value       = "kubectl -n socpilot get svc dashboard siem-server"
}

output "ecr_app_repository" {
  value = aws_ecr_repository.images["app"].repository_url
}

output "ecr_web_repository" {
  value = aws_ecr_repository.images["web"].repository_url
}

output "efs_file_system_id" {
  value = aws_efs_file_system.reports.id
}

output "vpc_id" {
  value = module.vpc.vpc_id
}
