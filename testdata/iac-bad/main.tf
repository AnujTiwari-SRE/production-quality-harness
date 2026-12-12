resource "aws_s3_bucket" "assets" {
  bucket = "assets"
  acl    = "public-read"
}
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
}
resource "aws_iam_policy" "admin" {
  policy = jsonencode({ Action = "*", Resource = "*" })
}
provider "aws" {
  access_key = "abc123x"
}
