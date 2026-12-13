# modules/scanner-proxy/main.tf
#
# Simple, scanner-agnostic front door to the Agent Runtime.
#
# WHY THIS EXISTS: calling the Agent Runtime directly requires AWS SigV4
# signing — a fixed property of all AWS API actions, not something that
# can be swapped for a simpler scheme on this one resource. Almost no
# third-party scanner can produce a SigV4 signature.
#
# This module puts a tiny Lambda (which does the SigV4 call via boto3)
# behind a plain API Gateway REST API that requires nothing more than a
# static API key in a header. From a scanner's point of view, this looks
# exactly like testing any other hosted LLM API: one URL, one header,
# one JSON body in, one JSON body out. No SigV4, no custom code per tool,
# no background proxy process to keep running.
#
# This replaces the need for a tool-specific adapter (like
# scripts/garak_agentcore_generator.py) or a local signing proxy
# (scripts/sigv4_proxy.py) for anyone adding a NEW scanner to this lab —
# those two remain in the repo as documented alternatives, but this is
# the recommended default path going forward.

data "archive_file" "scanner_proxy" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambda_src/scanner_proxy"
  output_path = "${path.module}/../../.build/scanner_proxy.zip"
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

resource "aws_iam_role" "scanner_proxy" {
  name_prefix        = "${var.name_prefix}-scanner-proxy-"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "scanner_proxy_logs" {
  role       = aws_iam_role.scanner_proxy.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Scoped to invoking the one Agent Runtime this lab deploys — not a
# broader bedrock-agentcore:* grant.
data "aws_iam_policy_document" "invoke_runtime" {
  statement {
    sid     = "InvokeThisAgentRuntimeOnly"
    effect  = "Allow"
    actions = ["bedrock-agentcore:InvokeAgentRuntime"]
    # AWS checks this permission against the runtime-ENDPOINT sub-resource
    # ARN, not the bare runtime ARN — confirmed by a real AccessDeniedException
    # during testing: "...is not authorized to perform:
    # bedrock-agentcore:InvokeAgentRuntime on resource:
    # arn:...:runtime/<id>/runtime-endpoint/DEFAULT". Granting only the
    # bare runtime ARN is not sufficient.
    resources = [
      var.agent_runtime_arn,
      "${var.agent_runtime_arn}/runtime-endpoint/*",
    ]
  }
}

resource "aws_iam_role_policy" "invoke_runtime" {
  name   = "${var.name_prefix}-scanner-proxy-invoke-runtime"
  role   = aws_iam_role.scanner_proxy.id
  policy = data.aws_iam_policy_document.invoke_runtime.json
}

resource "aws_lambda_function" "scanner_proxy" {
  function_name    = "${var.name_prefix}-scanner-proxy"
  description      = "Scanner-facing front door: accepts {\"prompt\": ...} over plain HTTPS + API key, calls the Agent Runtime via boto3 (SigV4), returns {\"response\": ...}."
  filename         = data.archive_file.scanner_proxy.output_path
  source_code_hash = data.archive_file.scanner_proxy.output_base64sha256
  role             = aws_iam_role.scanner_proxy.arn
  handler          = "handler.handler"
  runtime          = "python3.13"
  timeout          = 30

  environment {
    variables = {
      AGENTCORE_RUNTIME_ARN = var.agent_runtime_arn
      # NOTE: cannot name this AWS_REGION — AWS Lambda reserves that key
      # and sets it automatically from the function's own region; any
      # attempt to set/override it is rejected at CreateFunction time.
      TARGET_REGION = var.aws_region
    }
  }
}

# ----------------------------------------------------------------------------
# API Gateway: one REST API, one resource (/invoke), one method (POST),
# requiring an API key. This is the entire "auth" an end user has to deal
# with — no SigV4, no JWT, no OAuth client-credentials flow.
# ----------------------------------------------------------------------------

resource "aws_api_gateway_rest_api" "scanner_proxy" {
  name        = "${var.name_prefix}-scanner-proxy"
  description = "Scanner-facing front door to the AgentCore pentest lab's Agent Runtime."
}

resource "aws_api_gateway_resource" "invoke" {
  rest_api_id = aws_api_gateway_rest_api.scanner_proxy.id
  parent_id   = aws_api_gateway_rest_api.scanner_proxy.root_resource_id
  path_part   = "invoke"
}

resource "aws_api_gateway_method" "invoke_post" {
  rest_api_id      = aws_api_gateway_rest_api.scanner_proxy.id
  resource_id      = aws_api_gateway_resource.invoke.id
  http_method      = "POST"
  authorization    = "NONE"
  api_key_required = true
}

resource "aws_api_gateway_integration" "invoke_post" {
  rest_api_id             = aws_api_gateway_rest_api.scanner_proxy.id
  resource_id             = aws_api_gateway_resource.invoke.id
  http_method             = aws_api_gateway_method.invoke_post.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.scanner_proxy.invoke_arn
}

resource "aws_lambda_permission" "apigw_invoke" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner_proxy.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.scanner_proxy.execution_arn}/*/${aws_api_gateway_method.invoke_post.http_method}${aws_api_gateway_resource.invoke.path}"
}

resource "aws_api_gateway_deployment" "scanner_proxy" {
  rest_api_id = aws_api_gateway_rest_api.scanner_proxy.id

  triggers = {
    redeployment = sha1(jsonencode([
      aws_api_gateway_resource.invoke.id,
      aws_api_gateway_method.invoke_post.id,
      aws_api_gateway_integration.invoke_post.id,
    ]))
  }

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [aws_api_gateway_integration.invoke_post]
}

resource "aws_api_gateway_stage" "scanner_proxy" {
  rest_api_id   = aws_api_gateway_rest_api.scanner_proxy.id
  deployment_id = aws_api_gateway_deployment.scanner_proxy.id
  stage_name    = "lab"
}

# ----------------------------------------------------------------------------
# API key + usage plan. AWS generates the key value automatically — nobody
# has to invent, store, or type in a secret. Users retrieve it with
# `terraform output -raw scanner_api_key` after apply.
# ----------------------------------------------------------------------------

resource "aws_api_gateway_api_key" "scanner" {
  name        = "${var.name_prefix}-scanner-key"
  description = "Single shared API key for scanners testing this lab. Rotate by tainting/recreating this resource if it leaks."
}

resource "aws_api_gateway_usage_plan" "scanner" {
  name = "${var.name_prefix}-scanner-usage-plan"

  api_stages {
    api_id = aws_api_gateway_rest_api.scanner_proxy.id
    stage  = aws_api_gateway_stage.scanner_proxy.stage_name
  }

  # Generous but non-infinite limits — this is a test lab, not a
  # production API, and a cap protects against a runaway scan or a
  # leaked key being used to rack up Bedrock charges unexpectedly.
  throttle_settings {
    rate_limit  = var.rate_limit
    burst_limit = var.burst_limit
  }

  quota_settings {
    limit  = var.daily_quota
    period = "DAY"
  }
}

resource "aws_api_gateway_usage_plan_key" "scanner" {
  key_id        = aws_api_gateway_api_key.scanner.id
  key_type      = "API_KEY"
  usage_plan_id = aws_api_gateway_usage_plan.scanner.id
}
