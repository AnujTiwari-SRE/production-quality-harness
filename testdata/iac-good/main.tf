terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
resource "aws_s3_bucket" "assets" {
  bucket = "assets"
  acl    = "private"
}
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.10/32"]
  }
}
resource "aws_db_instance" "db" {
  publicly_accessible = false
  storage_encrypted   = true
}
resource "aws_ebs_volume" "data" {
  availability_zone = "x"
  encrypted         = true
}
resource "aws_iam_policy" "app" {
  policy = jsonencode({ Action = "s3:GetObject", Resource = "arn:aws:s3:::assets/*" })
}
