data "aws_caller_identity" "current" {}
data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  name       = "northbridge-ai"
  account_id = data.aws_caller_identity.current.account_id
  azs        = slice(data.aws_availability_zones.available.names, 0, var.availability_zone_count)
}

module "network" {
  source                    = "./modules/network"
  name                      = local.name
  region                    = var.region
  vpc_cidr                  = var.vpc_cidr
  azs                       = local.azs
  allowed_model_arns        = var.allowed_model_arns
  extra_interface_endpoints = var.extra_interface_endpoints
  flow_log_bucket_arn       = module.logging.log_bucket_arn
  account_id                = local.account_id

  # Flow-log delivery must start only after the bucket policy that authorises it exists.
  depends_on = [module.logging]
}

module "logging" {
  source                     = "./modules/logging"
  name                       = local.name
  region                     = var.region
  account_id                 = local.account_id
  log_prompt_text            = var.log_prompt_text
  enable_bedrock_data_events = var.enable_bedrock_data_events
  force_destroy              = var.demo_force_destroy
  log_retention_days         = var.log_retention_days
}

module "model_service" {
  source             = "./modules/model_service"
  name               = local.name
  region             = var.region
  approved_regions   = var.approved_regions
  allowed_model_arns = var.allowed_model_arns
  model_id           = var.model_id
  subnet_ids         = module.network.private_subnet_ids
  vpc_id             = module.network.vpc_id
  vpc_cidr           = var.vpc_cidr
  bedrock_vpce_id    = module.network.bedrock_runtime_endpoint_id
  allowed_model_ids  = var.allowed_model_ids
}
