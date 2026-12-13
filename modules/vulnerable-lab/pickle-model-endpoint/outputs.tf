# modules/vulnerable-lab/pickle-model-endpoint/outputs.tf

output "lambda_arn" {
  value = aws_lambda_function.pickle_endpoint.arn
}

output "malicious_object_s3_uri" {
  value = "s3://${var.artifacts_bucket}/${aws_s3_object.malicious_model.key}"
}
