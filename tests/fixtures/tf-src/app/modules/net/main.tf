data "aws_partition" "current" {}

resource "aws_s3_bucket_policy" "logs" {
  bucket = "net-logs"
  policy = "arn:aws:s3:::net-logs"
}
