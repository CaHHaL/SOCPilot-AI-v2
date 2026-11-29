# ── Cluster bootstrap done by Terraform ───────────────────────────────────────
# Everything the application needs to exist BEFORE the pipeline deploys it: namespace, storage
# classes (which need the EFS id) and the secrets. The workloads themselves are deployed by Jenkins.

resource "kubernetes_namespace_v1" "app" {
  metadata {
    name = "socpilot"
    labels = {
      "pod-security.kubernetes.io/enforce" = "baseline"
      "pod-security.kubernetes.io/warn"    = "restricted"
    }
  }

  # Deleting the namespace deletes the load balancers and volumes Jenkins created, which must
  # finish before the VPC can be removed - hence the generous timeout and the explicit ordering.
  timeouts {
    delete = "20m"
  }

  depends_on = [module.eks, aws_eks_addon.ebs_csi, aws_eks_addon.efs_csi]
}

resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = "socpilot-secrets"
    namespace = kubernetes_namespace_v1.app.metadata[0].name
  }

  data = {
    GROQ_API_KEY        = var.groq_api_key
    ABUSEIPDB_API_KEY   = var.abuseipdb_api_key
    VIRUSTOTAL_API_KEY  = var.virustotal_api_key
    NVD_API_KEY         = var.nvd_api_key
    WAZUH_WEBHOOK_TOKEN = random_password.webhook_token.result
    DASHBOARD_PASSWORD  = random_password.dashboard.result
  }
}

# Shared reports volume (ReadWriteMany) on EFS
resource "kubernetes_storage_class_v1" "efs" {
  metadata {
    name = "efs-sc"
  }
  storage_provisioner = "efs.csi.aws.com"
  parameters = {
    provisioningMode = "efs-ap"
    fileSystemId     = aws_efs_file_system.reports.id
    directoryPerms   = "770"
    gidRangeStart    = "10001"
    gidRangeEnd      = "10001"
    basePath         = "/socpilot"
  }

  depends_on = [aws_efs_mount_target.reports, aws_eks_addon.efs_csi]
}

# ChromaDB volume (single writer) on EBS. reclaimPolicy Delete so `terraform destroy` leaves nothing behind.
resource "kubernetes_storage_class_v1" "gp3" {
  metadata {
    name = "gp3"
  }
  storage_provisioner    = "ebs.csi.aws.com"
  reclaim_policy         = "Delete"
  volume_binding_mode    = "WaitForFirstConsumer"
  allow_volume_expansion = true
  parameters = {
    type      = "gp3"
    encrypted = "true"
  }

  depends_on = [aws_eks_addon.ebs_csi]
}
