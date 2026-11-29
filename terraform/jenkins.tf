# ── Jenkins CI/CD server (fully automatic) ────────────────────────────────────
# One EC2 instance boots, clones the repository, builds the Jenkins image from jenkins/
# and starts it. Jenkins configures itself (admin user, pipeline job, GitHub triggers) from
# jenkins/casc.yaml, runs its first build immediately and then builds + deploys on every push.
# It reaches AWS through the instance role below - no access keys anywhere.

resource "random_password" "jenkins_admin" {
  length  = 20
  special = false
}

resource "random_password" "webhook_token" {
  length  = 32
  special = false
}

resource "random_password" "dashboard" {
  length  = 16
  special = false
}

# ── IAM: what the pipeline may do in AWS ──────────────────────────────────────
resource "aws_iam_role" "jenkins" {
  name = "${var.name}-jenkins"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_instance_profile" "jenkins" {
  name = "${var.name}-jenkins"
  role = aws_iam_role.jenkins.name
}

resource "aws_iam_role_policy" "jenkins" {
  name = "ecr-push-and-eks-describe"
  role = aws_iam_role.jenkins.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
          "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
        ]
        Resource = [for r in aws_ecr_repository.images : r.arn]
      },
      {
        Effect   = "Allow"
        Action   = "eks:DescribeCluster"
        Resource = "arn:aws:eks:${var.region}:${data.aws_caller_identity.current.account_id}:cluster/${var.name}"
      },
    ]
  })
}

# Lets you open a shell on the server from the AWS console (Session Manager) - no SSH keys needed.
resource "aws_iam_role_policy_attachment" "jenkins_ssm" {
  role       = aws_iam_role.jenkins.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# ── Network ───────────────────────────────────────────────────────────────────
resource "aws_eip" "jenkins" {
  domain = "vpc"
  tags   = { Name = "${var.name}-jenkins" }
}

resource "aws_security_group" "jenkins" {
  name_prefix = "${var.name}-jenkins-"
  description = "Jenkins UI from your IP only"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description = "Jenkins UI"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = local.admin_cidrs
  }

  egress {
    description = "Outbound (GitHub, package mirrors, AWS APIs, container registries)"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  lifecycle {
    create_before_destroy = true
  }
}

# ── The server ────────────────────────────────────────────────────────────────
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

locals {
  jenkins_url = "http://${aws_eip.jenkins.public_ip}:8080"
  # Dashboard is reachable from you and from the Jenkins server (which smoke-tests it).
  dashboard_cidrs = join(",", distinct(concat(local.admin_cidrs, ["${aws_eip.jenkins.public_ip}/32"])))
  clone_url       = var.github_token == "" ? var.repo_url : replace(var.repo_url, "https://", "https://x-access-token:${var.github_token}@")
}

resource "aws_instance" "jenkins" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.jenkins_instance_type
  subnet_id                   = module.vpc.public_subnets[0]
  vpc_security_group_ids      = [aws_security_group.jenkins.id]
  iam_instance_profile        = aws_iam_instance_profile.jenkins.name
  associate_public_ip_address = true

  # Hop limit 2 lets the Jenkins *container* use the instance role (IMDSv2 stays required).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
  }

  root_block_device {
    volume_size = 60
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = templatefile("${path.module}/templates/jenkins_user_data.sh.tftpl", {
    clone_url       = local.clone_url
    repo_url        = var.repo_url
    repo_branch     = var.repo_branch
    github_token    = var.github_token
    admin_password  = random_password.jenkins_admin.result
    jenkins_url     = local.jenkins_url
    region          = var.region
    cluster_name    = var.name
    dashboard_cidrs = local.dashboard_cidrs
  })
  user_data_replace_on_change = true

  tags = { Name = "${var.name}-jenkins" }

  depends_on = [aws_iam_role_policy.jenkins, aws_ecr_repository.images]
}

resource "aws_eip_association" "jenkins" {
  instance_id   = aws_instance.jenkins.id
  allocation_id = aws_eip.jenkins.id
}
