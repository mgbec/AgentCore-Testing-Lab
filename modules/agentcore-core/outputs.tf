# modules/agentcore-core/outputs.tf

output "agent_runtime_arn" {
  value = aws_bedrockagentcore_agent_runtime.lab.agent_runtime_arn
}

output "gateway_url" {
  value = aws_bedrockagentcore_gateway.lab.gateway_url
}

output "gateway_id" {
  value = aws_bedrockagentcore_gateway.lab.gateway_id
}

output "gateway_arn" {
  value = aws_bedrockagentcore_gateway.lab.gateway_arn
}

output "gateway_role_name" {
  value = aws_iam_role.gateway.name
}

output "workload_identity_name" {
  value = aws_bedrockagentcore_gateway.lab.workload_identity_details[0].workload_identity_arn
}

output "artifacts_bucket" {
  value = aws_s3_bucket.artifacts.id
}

output "memory_id" {
  value = aws_bedrockagentcore_memory.lab.id
}
