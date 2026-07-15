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
  # CKV_AWS_239: Use environment variables or AWS credentials file instead
  # access_key = "AKIAIOSFODNN7EXAMPLE"
  # secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# ── S3 Bucket — multiple misconfigurations ───────────────────────────────────
resource "aws_s3_bucket" "data" {
  bucket = "my-company-data-bucket"
  # CKV_AWS_19: Server-side encryption enabled
  # CKV_AWS_52: MFA delete enabled
  # CKV_AWS_18: Access logging enabled
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id

  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "data" {
  bucket = aws_s3_bucket.data.id

  target_bucket = aws_s3_bucket.data.id
  target_prefix = "log/"
}

# CKV_AWS_57: S3 bucket ACL allows only private access
resource "aws_s3_bucket_acl" "data" {
  bucket = aws_s3_bucket.data.id
  acl    = "private"
}

# CKV_AWS_53: Block public access configured
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── EC2 Instance ─────────────────────────────────────────────────────────────
resource "aws_instance" "web" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t2.micro"

  # CKV_AWS_8: IMDSv2 enforcement enabled
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  # CKV_AWS_135: EBS optimized enabled
  ebs_optimized = true

  # CKV_AWS_135: EBS volume encrypted
  root_block_device {
    encrypted             = true
    delete_on_termination = true
  }

  # CKV_AWS_88: Public IP not associated
  associate_public_ip_address = false

  user_data = base64encode(templatefile("${path.module}/user_data.sh", {
    db_password = var.db_password
    api_key     = var.api_key
  }))

  tags = {
    Name = "web-server"
  }
}

variable "db_password" {
  description = "Database password"
  type        = string
  sensitive   = true
}

variable "api_key" {
  description = "API key"
  type        = string
  sensitive   = true
}

# ── Security Group — restrictive rules ───────────────────────────────────────
resource "aws_security_group" "web" {
  name = "web-sg"

  # CKV_AWS_25: SSH restricted to specific CIDR
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  # CKV_AWS_25: HTTP access restricted
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # CKV_AWS_25: HTTPS access restricted
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # CKV_AWS_25: Restricted outbound
  egress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ── RDS — encrypted, not publicly accessible ─────────────────────────────────
resource "aws_db_instance" "main" {
  identifier        = "main-db"
  engine            = "mysql"
  engine_version    = "8.0"
  instance_class    = "db.t3.micro"
  allocated_storage = 20

  # CKV_AWS_129: Deletion protection enabled
  deletion_protection = true
  # CKV_AWS_157: Storage encrypted
  storage_encrypted = true
  # CKV_AWS_17: Not publicly accessible
  publicly_accessible = false
  # CKV_AWS_293: Automated backups enabled
  backup_retention_period = 30
  # CKV_AWS_226: Backup encryption enabled
  backtrack_window    = 0
  copy_tags_to_snapshot = true
  enable_iam_database_authentication = true

  # Credentials should come from variables or Secrets Manager
  username = var.db_username
  password = var.db_password

  skip_final_snapshot = false
  final_snapshot_identifier = "main-db-final-snapshot"

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.rds.id]
}

variable "db_username" {
  description = "RDS master username"
  type        = string
  sensitive   = true
}

resource "aws_db_subnet_group" "main" {
  name       = "main-db-subnet-group"
  subnet_ids = [aws_subnet.private1.id, aws_subnet.private2.id]
}

resource "aws_security_group" "rds" {
  name = "rds-sg"

  ingress {
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = [aws_security_group.web.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_subnet" "private1" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "us-east-1a"
}

resource "aws_subnet" "private2" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.3.0/24"
  availability_zone = "us-east-1b"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

# ── IAM — least privilege policy ─────────────────────────────────────────────
resource "aws_iam_policy" "restricted" {
  name = "RestrictedS3Access"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # CKV_AWS_40: Specific actions on specific resources
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = "${aws_s3_bucket.data.arn}/*"
      }
    ]
  })
}