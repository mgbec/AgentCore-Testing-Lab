# modules/mcp-target-safe/outputs.tf

output "tool_name" {
  value = "get_current_time_utc"
}

output "lambda_arn" {
  value = aws_lambda_function.clock_tool.arn
}
