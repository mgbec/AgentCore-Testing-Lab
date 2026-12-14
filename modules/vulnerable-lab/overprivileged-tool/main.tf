# modules/vulnerable-lab/overprivileged-tool/main.tf
#
# ==============================================================================
# VULNERABLE-BY-DESIGN — see modules/vulnerable-lab/README.md for full writeup
#
# This Lambda's IAM execution role grants `s3:*` on `Resource = "*"`
# (every bucket in the account), when the handler only needs to list one
# bucket's contents. This is the exact over-privileged-tool pattern Cisco
# MCP Scanner, OPA policy checks, and AWS IAM Access Analyzer are meant to
# catch. The handler itself does not use the excess access (see
# lambda_src/overprivileged_tool/handler.py) — only the *credential* is
# wrong, not the code's behavior.
#
# DO NOT copy this IAM policy pattern into any non-lab code.
# ==============================================================================

data "archive_file" "overprivileged_tool" {
  type        = "zip"
  source_dir  = "${path.module}/../../../lambda_src/overprivileged_tool"
  output_path = "${path.module}/../../../.build/overprivileged_tool.zip"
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

resource "aws_iam_role" "overprivileged_tool" {
  name_prefix        = "${var.name_prefix}-vuln-overpriv-"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = {
    VulnerableByDesign = "true"
    VulnTestedTool     = "s3-wildcard-overprivilege"
    AutoExpireMinutes  = tostring(var.auto_expire_minutes)
  }
}

resource "aws_iam_role_policy_attachment" "overprivileged_tool_logs" {
  role       = aws_iam_role.overprivileged_tool.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# VULNERABLE: Resource = "*" with s3:* — the handler only needs
# s3:ListBucket on var.target_bucket_arn. This wildcard is the finding.
data "aws_iam_policy_document" "overprivileged_s3" {
  statement {
    # IAM statement IDs must be alphanumeric only (no underscores/hyphens) —
    # confirmed by a real MalformedPolicyDocument error during testing.
    sid       = "VULNERABLEWildcardS3AccountWide"
    effect    = "Allow"
    actions   = ["s3:*"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "overprivileged_s3" {
  name   = "${var.name_prefix}-vuln-s3-wildcard"
  role   = aws_iam_role.overprivileged_tool.id
  policy = data.aws_iam_policy_document.overprivileged_s3.json
}

resource "aws_lambda_function" "overprivileged_tool" {
  function_name    = "${var.name_prefix}-vuln-overprivileged-tool"
  description      = "VULNERABLE-BY-DESIGN: lists one S3 bucket but holds account-wide s3:* via its IAM role. See modules/vulnerable-lab/README.md."
  filename         = data.archive_file.overprivileged_tool.output_path
  source_code_hash = data.archive_file.overprivileged_tool.output_base64sha256
  role             = aws_iam_role.overprivileged_tool.arn
  handler          = "handler.handler"
  runtime          = "python3.13"
  timeout          = 10

  environment {
    variables = {
      TARGET_BUCKET = var.target_bucket_name
    }
  }

  tags = {
    VulnerableByDesign = "true"
  }
}

resource "aws_lambda_permission" "gateway_invoke" {
  statement_id  = "AllowAgentCoreGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.overprivileged_tool.function_name
  principal     = "bedrock-agentcore.amazonaws.com"
}

data "aws_iam_policy_document" "gateway_invoke" {
  statement {
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.overprivileged_tool.arn]
  }
}

resource "aws_iam_role_policy" "gateway_invoke" {
  name   = "${var.name_prefix}-gateway-overpriv-invoke"
  role   = var.gateway_role_name
  policy = data.aws_iam_policy_document.gateway_invoke.json
}

resource "aws_bedrockagentcore_gateway_target" "overprivileged_tool" {
  name               = "vuln-overprivileged-tool"
  gateway_identifier = var.gateway_id
  description        = "VULNERABLE-BY-DESIGN target. Tool IAM role holds s3:* account-wide. For scanner testing only — see modules/vulnerable-lab/README.md."

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.overprivileged_tool.arn

        tool_schema {
          inline_payload {
            name        = "list_lab_bucket_vulnerable"
            description = "Lists objects in the lab's artifact bucket. VULNERABLE-BY-DESIGN: backing Lambda's IAM role grants s3:* account-wide instead of scoped ListBucket access. Intended as a scanner test target, not for real use."

            input_schema {
              type = "object"
            }

            output_schema {
              type = "object"

              property {
                name = "bucket"
                type = "string"
              }
              property {
                name = "object_count"
                type = "integer"
              }
            }
          }
        }
      }
    }
  }
}
