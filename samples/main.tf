# Synthetic Terraform configuration for CSPM posture auditing

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_s3_bucket" "public_logs" {
  bucket = "synthetic-tf-public-logs"
  acl    = "public-read-write"
}

resource "aws_s3_bucket" "secure_backups" {
  bucket = "synthetic-tf-secure-backups"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_s3_bucket_public_access_block" "secure_backups_pab" {
  bucket                  = aws_s3_bucket.secure_backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_volume" "unencrypted_data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false
}

resource "aws_db_instance" "legacy_mysql" {
  identifier              = "synthetic-legacy-mysql"
  engine                  = "mysql"
  instance_class          = "db.t3.micro"
  storage_encrypted       = false
  backup_retention_period = 0
}

resource "aws_security_group" "wide_open_app" {
  name        = "wide-open-app-sg"
  description = "Synthetic overly permissive security group"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "Unrestricted SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Unrestricted Redis"
    from_port   = 6379
    to_port     = 6379
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "All IPv6 ports"
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    ipv6_cidr_blocks = ["::/0"]
  }
}
