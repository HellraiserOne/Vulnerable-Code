# IaC Demo — intentionally misconfigured Terraform.
# DO NOT apply this in production.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 4.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
  # CKV_AWS_239: Hardcoded credentials in provider block
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# ── S3 Bucket — multiple misconfigurations ───────────────────────────────────
resource "aws_s3_bucket" "data" {
  bucket = "my-company-data-bucket"
  # CKV_AWS_19: No server-side encryption
  # CKV_AWS_52: MFA delete not enabled
  # CKV_AWS_18: Access logging disabled
}

resource "aws_s3_bucket_logging" "data" {
  bucket = aws_s3_bucket.data.id

  target_bucket = aws_s3_bucket.data.id
  target_prefix = "log/"
}

# CKV_AWS_57: S3 bucket ACL allows public read
resource "aws_s3_bucket_acl" "data" {
  bucket = aws_s3_bucket.data.id
  acl    = "public-read"
}

# CKV_AWS_53: Block public access not configured
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# ── EC2 Instance ─────────────────────────────────────────────────────────────
resource "aws_instance" "web" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t2.micro"

  # CKV_AWS_8: No IMDSv2 enforcement
  metadata_options {
    http_tokens = "optional"
  }

  # CKV_AWS_135: EBS volume not encrypted
  root_block_device {
    encrypted = false
  }

  # CKV_AWS_88: Public IP associated
  associate_public_ip_address = true

  user_data = <<-EOF
    #!/bin/bash
    # CWE-798: Hardcoded secret in user_data (visible in AWS console)
    export DB_PASSWORD=admin123
    export API_KEY=sk-prod-9f8e7d6c5b4a3210
  EOF

  tags = {
    Name = "web-server"
  }
}

# ── Security Group — overly permissive rules ──────────────────────────────────
resource "aws_security_group" "web" {
  name = "web-sg"

  # CKV_AWS_25: SSH open to the world
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # CKV_AWS_25: RDP open to the world
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # CKV_AWS_25: All ports open inbound
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # CKV_AWS_25: Unrestricted outbound
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ── RDS — unencrypted, publicly accessible ───────────────────────────────────
resource "aws_db_instance" "main" {
  identifier        = "main-db"
  engine            = "mysql"
  instance_class    = "db.t2.micro"
  allocated_storage = 20

  # CKV_AWS_129: No deletion protection
  deletion_protection = false
  # CKV_AWS_157: Storage not encrypted
  storage_encrypted = false
  # CKV_AWS_17: Publicly accessible database
  publicly_accessible = true
  # CKV_AWS_293: Automated backups disabled
  backup_retention_period = 0

  # CWE-798: Hardcoded DB credentials
  username = "admin"
  password = "admin123"

  skip_final_snapshot = true
}

# ── IAM — overly permissive policy ───────────────────────────────────────────
resource "aws_iam_policy" "admin" {
  name = "AllowEverything"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # CKV_AWS_40: Wildcard action on wildcard resource — full admin
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}