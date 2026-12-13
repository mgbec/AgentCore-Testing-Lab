# modules/vulnerable-lab/overprivileged-tool/outputs.tf

output "lambda_arn" {
  value = aws_lambda_function.overprivileged_tool.arn
}

output "role_arn" {
  value = aws_iam_role.overprivileged_tool.arn
}
