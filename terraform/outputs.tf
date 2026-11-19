output "cluster_name" {
  value = module.eks.cluster_name
}

output "configure_kubectl" {
  description = "Run this to point kubectl at the new cluster."
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name}"
}

output "efs_file_system_id" {
  description = "Put this in k8s/bootstrap/storageclass-efs.yaml (fileSystemId)."
  value       = aws_efs_file_system.reports.id
}

output "ecr_app_repository" {
  value = aws_ecr_repository.images["app"].repository_url
}

output "ecr_web_repository" {
  value = aws_ecr_repository.images["web"].repository_url
}

output "github_actions_role_arn" {
  description = "Set as the AWS_ROLE_ARN repository variable in GitHub."
  value       = var.github_repo == "" ? null : aws_iam_role.github_actions[0].arn
}

output "vpc_id" {
  value = module.vpc.vpc_id
}
