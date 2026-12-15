# modules/gateway-observability/outputs.tf

output "log_group_name" {
  description = "CloudWatch log group receiving the Gateway's delivered APPLICATION_LOGS."
  value       = aws_cloudwatch_log_group.gateway.name
}

output "log_group_arn" {
  value = aws_cloudwatch_log_group.gateway.arn
}
