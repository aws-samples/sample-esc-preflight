terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "eusc-de-east-1"
}

variable "queue_arn" {
  type    = string
  default = "arn:aws:sqs:eusc-de-east-1:111122223333:from-variable"
}

# One literal in one attribute.
resource "aws_codebuild_project" "unique" {
  name         = "unique"
  service_role = "arn:aws:iam::111122223333:role/unique" # the build role
}

# The same literal in two resources: it is in each block once.
resource "aws_lambda_function" "first" {
  function_name = "first"
  role          = "arn:aws:iam::111122223333:role/shared"
}

resource "aws_lambda_function" "second" {
  function_name = "second"
  role          = "arn:aws:iam::111122223333:role/shared"
}

# The value comes from a variable: the owner decides.
resource "aws_sns_topic_subscription" "from_variable" {
  protocol  = "sqs"
  endpoint  = var.queue_arn
  topic_arn = "topic"
}

# An escaped `$${` is part of the literal and stays as it is.
resource "aws_ssm_parameter" "escaped" {
  name  = "escaped"
  type  = "String"
  value = "arn:aws:s3:::bucket/$${aws:username}/*"
}

# One edit for both instances.
resource "aws_sqs_queue" "counted" {
  count                = 2
  name                 = "counted"
  redrive_allow_policy = "x"
  kms_master_key_id    = "arn:aws:kms:eusc-de-east-1:111122223333:alias/q"
}

module "net" {
  source = "./modules/net"
}

# A module from a registry is not edited.
module "registry" {
  source = "terraform-aws-modules/iam/aws"
}
