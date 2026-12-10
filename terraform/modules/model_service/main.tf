# The bank's AI service tier: a Lambda in the private subnets. Your laptop invokes it
# through the normal AWS API; it reaches Bedrock only over the bedrock-runtime endpoint.
# No resource-based policy is attached, so only IAM principals in this account that are
# granted lambda:InvokeFunction on it can call it. Keep that grant narrow.

variable "name" { type = string }
variable "region" { type = string }
variable "approved_regions" { type = list(string) }
variable "allowed_model_arns" { type = list(string) }
variable "model_id" { type = string }
variable "subnet_ids" { type = list(string) }
variable "vpc_id" { type = string }
variable "vpc_cidr" { type = string }
variable "bedrock_vpce_id" { type = string }
variable "allowed_model_ids" { type = list(string) }

data "archive_file" "package" {
  type        = "zip"
  source_dir  = "${path.root}/../build/lambda"
  output_path = "${path.root}/../build/model_service.zip"
}

resource "aws_iam_role" "model_service" {
  name = "${var.name}-model-service"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "bedrock_invoke" {
  name = "invoke-allowlisted-models-via-endpoint"
  role = aws_iam_role.model_service.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InvokeAllowlistedModelsThroughPrivateEndpoint"
        Effect   = "Allow"
        Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
        Resource = var.allowed_model_arns
        Condition = {
          StringEquals = { "aws:SourceVpce" = var.bedrock_vpce_id }
        }
      },
      {
        Sid      = "DenyBedrockOutsideApprovedRegions"
        Effect   = "Deny"
        Action   = "bedrock:*"
        Resource = "*"
        Condition = {
          StringNotEquals = { "aws:RequestedRegion" = var.approved_regions }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "vpc_access" {
  role       = aws_iam_role.model_service.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_security_group" "model_service" {
  name        = "${var.name}-model-service"
  description = "Model service: HTTPS to VPC endpoints only"
  vpc_id      = var.vpc_id

  egress {
    description = "HTTPS to interface endpoints inside the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_lambda_function" "model_service" {
  function_name    = "${var.name}-model-service"
  role             = aws_iam_role.model_service.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.package.output_path
  source_code_hash = data.archive_file.package.output_base64sha256
  timeout          = 60
  memory_size      = 256

  vpc_config {
    subnet_ids         = var.subnet_ids
    security_group_ids = [aws_security_group.model_service.id]
  }

  environment {
    variables = {
      MODEL_ID          = var.model_id
      ALLOWED_MODEL_IDS = join(",", distinct(concat([var.model_id], var.allowed_model_ids)))
      BEDROCK_REGION    = var.region
    }
  }
}

output "function_name" { value = aws_lambda_function.model_service.function_name }
