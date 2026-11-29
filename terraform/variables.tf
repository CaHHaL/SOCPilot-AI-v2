variable "region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "ap-south-1"
}

variable "name" {
  description = "Name prefix for every resource (also the EKS cluster name)."
  type        = string
  default     = "socpilot"
}

variable "vpc_cidr" {
  description = "CIDR block of the VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "az_count" {
  description = "Number of availability zones to spread across (2 is enough for HA)."
  type        = number
  default     = 2
}

variable "kubernetes_version" {
  description = "EKS control-plane version."
  type        = string
  default     = "1.31"
}

variable "node_instance_types" {
  description = "Worker instance types. The AI engine loads an embedding model, so avoid <8 GiB RAM."
  type        = list(string)
  default     = ["t3.large"]
}

variable "node_min_size" {
  type    = number
  default = 2
}

variable "node_max_size" {
  type    = number
  default = 4
}

variable "node_desired_size" {
  type    = number
  default = 2
}

# ── CI/CD source ──────────────────────────────────────────────────────────────
variable "repo_url" {
  description = "HTTPS URL of the GitHub repository Jenkins builds on every push."
  type        = string
  default     = "https://github.com/CaHHaL/SOCPilot-AI-v2.git"
}

variable "repo_branch" {
  description = "Branch that triggers the pipeline."
  type        = string
  default     = "main"
}

variable "github_token" {
  description = "Only for a PRIVATE repository: a GitHub personal access token with read access."
  type        = string
  default     = ""
  sensitive   = true
}

variable "jenkins_instance_type" {
  description = "EC2 size of the Jenkins server (it builds a PyTorch image, so 8 GiB RAM is the minimum)."
  type        = string
  default     = "t3.large"
}

# ── Access ────────────────────────────────────────────────────────────────────
variable "extra_cidrs" {
  description = "Additional CIDRs (e.g. a classmate or lab network) allowed to reach the cluster API, Jenkins and the dashboard. Your own IP is added automatically."
  type        = list(string)
  default     = []
}

# ── Application secrets (all optional) ────────────────────────────────────────
variable "groq_api_key" {
  description = "Groq API key for LLM reasoning. Empty = offline rule-based mode."
  type        = string
  default     = ""
  sensitive   = true
}

variable "abuseipdb_api_key" {
  type      = string
  default   = ""
  sensitive = true
}

variable "virustotal_api_key" {
  type      = string
  default   = ""
  sensitive = true
}

variable "nvd_api_key" {
  type      = string
  default   = ""
  sensitive = true
}
