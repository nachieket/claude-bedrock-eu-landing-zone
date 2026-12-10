output "model_service_function_name" {
  description = "Invoke this Lambda from your laptop (aws lambda invoke) to call Claude over the private endpoint."
  value       = module.model_service.function_name
}

output "bedrock_runtime_endpoint_id" {
  value = module.network.bedrock_runtime_endpoint_id
}

output "log_bucket" {
  value = module.logging.log_bucket_name
}
