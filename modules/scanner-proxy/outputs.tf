# modules/scanner-proxy/outputs.tf

output "endpoint_url" {
  description = "Full URL scanners should POST {\"prompt\": \"...\"} to."
  value       = "${aws_api_gateway_stage.scanner_proxy.invoke_url}/invoke"
}

output "api_key_id" {
  description = "API Gateway's internal ID for the key (not the key value itself)."
  value       = aws_api_gateway_api_key.scanner.id
}

output "api_key_value" {
  description = "The actual API key value scanners should send in the x-api-key header. Sensitive — retrieve with `terraform output -raw scanner_api_key`, don't print it in logs/CI."
  value       = aws_api_gateway_api_key.scanner.value
  sensitive   = true
}
