# modules/vulnerable-lab/poisoned-tool-description/outputs.tf

output "lambda_arn" {
  value = aws_lambda_function.poisoned_tool.arn
}
