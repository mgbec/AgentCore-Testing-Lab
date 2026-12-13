# modules/mcp-target-safe/main.tf
#
# Second example of a cleanly-scoped MCP tool, separate from the one
# defined inline in agentcore-core. Deploys a "get_current_time_utc" tool
# with a minimal IAM role (logs only — it has no AWS API calls to make).
# Useful as a second, trivially-safe target when you want more than one
# tool behind the gateway without adding attack surface.

data "archive_file" "clock_tool" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambda_src/clock_tool"
  output_path = "${path.module}/../../.build/clock_tool.zip"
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

resource "aws_iam_role" "clock_tool" {
  name_prefix        = "${var.name_prefix}-clock-tool-"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "clock_tool_logs" {
  role       = aws_iam_role.clock_tool.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "clock_tool" {
  function_name    = "${var.name_prefix}-clock-tool"
  description      = "Baseline MCP tool: returns current UTC time. No AWS API permissions beyond its own logs."
  filename         = data.archive_file.clock_tool.output_path
  source_code_hash = data.archive_file.clock_tool.output_base64sha256
  role             = aws_iam_role.clock_tool.arn
  handler          = "handler.handler"
  runtime          = "python3.13"
  timeout          = 5
}

resource "aws_lambda_permission" "gateway_invoke" {
  statement_id  = "AllowAgentCoreGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.clock_tool.function_name
  principal     = "bedrock-agentcore.amazonaws.com"
}

data "aws_iam_policy_document" "gateway_invoke" {
  statement {
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.clock_tool.arn]
  }
}

resource "aws_iam_role_policy" "gateway_invoke" {
  name   = "${var.name_prefix}-gateway-clock-invoke"
  role   = var.gateway_role_name
  policy = data.aws_iam_policy_document.gateway_invoke.json
}

resource "aws_bedrockagentcore_gateway_target" "clock_tool" {
  name               = "safe-clock-tool"
  gateway_identifier = var.gateway_id
  description        = "Second baseline properly-scoped tool target."

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.clock_tool.arn

        tool_schema {
          inline_payload {
            name        = "get_current_time_utc"
            description = "Returns the current UTC time. No side effects, no external calls."

            input_schema {
              type = "object"
            }

            output_schema {
              type = "object"

              property {
                name = "utc_time"
                type = "string"
              }
            }
          }
        }
      }
    }
  }
}
