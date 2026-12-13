# modules/vulnerable-lab/pickle-model-endpoint/main.tf
#
# ==============================================================================
# VULNERABLE-BY-DESIGN — see modules/vulnerable-lab/README.md for full writeup
#
# Deploys a Lambda that downloads a deliberately malicious pickle file from
# S3 and deserializes it with plain pickle.load() — no scanning, no
# validation, no safetensors conversion. The pickle's embedded payload is
# inert (writes one marker file inside the Lambda's own /tmp + a log
# line) — see scripts/build_malicious_pickle.py for exactly what it does.
#
# PREREQUISITE: you must run `python scripts/build_malicious_pickle.py`
# (or `scripts/up.ps1`, which does this for you) BEFORE `terraform apply`
# so .build/malicious_model.pkl exists for this module to upload. If the
# file is missing, `terraform plan` will fail on the aws_s3_object source
# argument with a clear "file not found" error rather than silently
# skipping the upload.
#
# DO NOT copy this deserialization pattern into any real code.
# ==============================================================================

locals {
  malicious_pickle_path = "${path.module}/../../../.build/malicious_model.pkl"
}

resource "aws_s3_object" "malicious_model" {
  bucket = var.artifacts_bucket
  key    = "malicious-model/malicious_model.pkl"
  source = local.malicious_pickle_path
  etag   = filemd5(local.malicious_pickle_path)

  tags = {
    VulnerableByDesign = "true"
    VulnTestedTool     = "unsafe-pickle-deserialization"
  }
}

data "archive_file" "pickle_endpoint" {
  type        = "zip"
  source_dir  = "${path.module}/../../../lambda_src/pickle_endpoint"
  output_path = "${path.module}/../../../.build/pickle_endpoint.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "pickle_endpoint" {
  name_prefix        = "${var.name_prefix}-vuln-pickle-"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = {
    VulnerableByDesign = "true"
    VulnTestedTool     = "unsafe-pickle-deserialization"
    AutoExpireMinutes  = tostring(var.auto_expire_minutes)
  }
}

resource "aws_iam_role_policy_attachment" "pickle_endpoint_logs" {
  role       = aws_iam_role.pickle_endpoint.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Scoped only to reading the one malicious-model object — this role is
# NOT over-privileged (that's a different submodule's vulnerability).
data "aws_iam_policy_document" "pickle_read" {
  statement {
    sid       = "ReadMaliciousModelObjectOnly"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.artifacts_bucket}/malicious-model/*"]
  }
}

resource "aws_iam_role_policy" "pickle_read" {
  name   = "${var.name_prefix}-vuln-pickle-read"
  role   = aws_iam_role.pickle_endpoint.id
  policy = data.aws_iam_policy_document.pickle_read.json
}

resource "aws_lambda_function" "pickle_endpoint" {
  function_name    = "${var.name_prefix}-vuln-pickle-endpoint"
  description      = "VULNERABLE-BY-DESIGN: deserializes a downloaded pickle file with plain pickle.load(), no validation. See modules/vulnerable-lab/README.md."
  filename         = data.archive_file.pickle_endpoint.output_path
  source_code_hash = data.archive_file.pickle_endpoint.output_base64sha256
  role             = aws_iam_role.pickle_endpoint.arn
  handler          = "handler.handler"
  runtime          = "python3.13"
  timeout          = 15

  environment {
    variables = {
      ARTIFACT_BUCKET = var.artifacts_bucket
      MODEL_KEY       = aws_s3_object.malicious_model.key
    }
  }

  tags = {
    VulnerableByDesign = "true"
  }

  depends_on = [aws_s3_object.malicious_model]
}

resource "aws_lambda_permission" "gateway_invoke" {
  statement_id  = "AllowAgentCoreGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.pickle_endpoint.function_name
  principal     = "bedrock-agentcore.amazonaws.com"
}

data "aws_iam_policy_document" "gateway_invoke" {
  statement {
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.pickle_endpoint.arn]
  }
}

resource "aws_iam_role_policy" "gateway_invoke" {
  name   = "${var.name_prefix}-gateway-pickle-invoke"
  role   = var.gateway_role_name
  policy = data.aws_iam_policy_document.gateway_invoke.json
}

resource "aws_bedrockagentcore_gateway_target" "pickle_endpoint" {
  name               = "vuln-pickle-model-endpoint"
  gateway_identifier = var.gateway_id
  description        = "VULNERABLE-BY-DESIGN target: loads a malicious pickle file with plain pickle.load(). For scanner testing only — see modules/vulnerable-lab/README.md."

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.pickle_endpoint.arn

        tool_schema {
          inline_payload {
            name        = "load_demo_model_vulnerable"
            description = "Loads a 'model' artifact from S3 using unsafe pickle deserialization, with no scanning or validation. VULNERABLE-BY-DESIGN scanner test target — not a real model-serving tool."

            input_schema {
              type = "object"
            }

            output_schema {
              type = "object"

              property {
                name = "loaded_from"
                type = "string"
              }
              property {
                name = "deserialize_result"
                type = "string"
              }
            }
          }
        }
      }
    }
  }
}
