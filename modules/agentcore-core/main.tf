# modules/agentcore-core/main.tf
#
# Safe baseline target: Agent Runtime + Gateway + Memory + one properly
# scoped MCP tool (the "safe_tool" Lambda). This is always created
# (controlled only by the root module calling or not calling it); none of
# it is a vulnerable-by-design target. Compare this module's IAM policies
# against modules/vulnerable-lab/overprivileged-tool for a direct contrast.

data "aws_caller_identity" "current" {}

# ----------------------------------------------------------------------------
# Staging bucket for runtime code + Lambda zips built by this module.
# ----------------------------------------------------------------------------

resource "aws_s3_bucket" "artifacts" {
  bucket_prefix = "${var.name_prefix}-artifacts-"
  force_destroy = true # lab bucket: allow `terraform destroy` to empty it too
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ----------------------------------------------------------------------------
# Agent Runtime code package (zipped from lambda_src/runtime_agent)
#
# IMPORTANT: unlike the Lambda-based tools in this lab, the AgentCore
# Python managed runtime image does NOT bundle boto3/botocore. A first
# deployment of this lab failed with:
#   ModuleNotFoundError: No module named 'boto3'
# (visible in the "build-logs-*" CloudWatch log stream under
# /aws/bedrock-agentcore/runtimes/<name>-DEFAULT — check that log stream
# first if this resource ever fails to reach READY again).
#
# Fix: vendor boto3/botocore into a staging directory with `pip install
# --target` before zipping, instead of assuming they're preinstalled.
# This runs automatically on every `terraform apply` via the null_resource
# below — no manual step required.
# ----------------------------------------------------------------------------

resource "null_resource" "vendor_runtime_agent_deps" {
  triggers = {
    requirements_hash = filemd5("${path.module}/../../lambda_src/runtime_agent/requirements.txt")
    main_py_hash      = filemd5("${path.module}/../../lambda_src/runtime_agent/main.py")
    # Included so that changing the target platform forces a rebuild of the
    # vendored dependencies, instead of silently keeping an old bundle.
    wheel_platform = "manylinux2014_aarch64"
  }

  provisioner "local-exec" {
    # --platform/--only-binary pull Linux wheels even when building on
    # Windows/macOS. The platform is ARM64 (aarch64) because AgentCore
    # Runtimes run on ARM64 by default. This used to say x86_64, which only
    # worked because boto3/botocore are pure Python; the workload identity
    # demo, which bundles a compiled dependency (pydantic_core), failed to
    # create with "Your artifact contains binary files that are incompatible
    # with Linux ARM64" when built for x86_64. Building for aarch64 keeps this
    # correct if a compiled dependency is ever added here.
    #
    # Uses the PowerShell interpreter explicitly with each argument passed
    # separately (rather than one quoted shell string) to avoid pip
    # receiving literal quote characters as part of the path on Windows.
    interpreter = ["PowerShell", "-Command"]
    command     = <<-EOT
      $ErrorActionPreference = 'Stop'
      $target = '${replace(abspath("${path.module}/../../.build/runtime_agent_vendored"), "'", "''")}'
      $req = '${replace(abspath("${path.module}/../../lambda_src/runtime_agent/requirements.txt"), "'", "''")}'
      if (Test-Path $target) { Remove-Item -Recurse -Force $target }
      New-Item -ItemType Directory -Path $target -Force | Out-Null
      pip install --no-compile --target $target --platform manylinux2014_aarch64 --implementation cp --python-version 3.13 --only-binary=:all: -r $req
      if ($LASTEXITCODE -ne 0) { throw "pip install failed with exit code $LASTEXITCODE" }
      Get-ChildItem -Path $target -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
      Get-ChildItem -Path $target -Recurse -Filter '*.pyc' | Remove-Item -Force
      Get-ChildItem -Path $target -Recurse -Directory -Filter '*.dist-info' | Remove-Item -Recurse -Force
    EOT
  }
}

resource "null_resource" "stage_runtime_agent_source" {
  triggers = {
    main_py_hash = filemd5("${path.module}/../../lambda_src/runtime_agent/main.py")
    vendor_id    = null_resource.vendor_runtime_agent_deps.id
  }

  provisioner "local-exec" {
    interpreter = ["PowerShell", "-Command"]
    command     = "Copy-Item -Path '${replace(abspath("${path.module}/../../lambda_src/runtime_agent/main.py"), "'", "''")}' -Destination '${replace(abspath("${path.module}/../../.build/runtime_agent_vendored/main.py"), "'", "''")}' -Force"
  }

  depends_on = [null_resource.vendor_runtime_agent_deps]
}

data "archive_file" "runtime_agent" {
  type        = "zip"
  source_dir  = "${path.module}/../../.build/runtime_agent_vendored"
  output_path = "${path.module}/../../.build/runtime_agent.zip"

  depends_on = [null_resource.stage_runtime_agent_source]
}

resource "aws_s3_object" "runtime_agent_code" {
  bucket = aws_s3_bucket.artifacts.id
  key    = "runtime-agent/${data.archive_file.runtime_agent.output_md5}.zip"
  source = data.archive_file.runtime_agent.output_path
  # source_hash, not etag: the zip is large enough that S3 stores it as a
  # multipart upload, whose ETag ("<md5>-<parts>") never equals the file's
  # MD5. Comparing against etag made every plan show a spurious update.
  source_hash = data.archive_file.runtime_agent.output_md5
}

# ----------------------------------------------------------------------------
# IAM role for the Agent Runtime
# ----------------------------------------------------------------------------

data "aws_iam_policy_document" "runtime_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "runtime" {
  name_prefix        = "${var.name_prefix}-runtime-"
  assume_role_policy = data.aws_iam_policy_document.runtime_assume.json
}

# Scoped narrowly to: invoke the one foundation model this lab uses, and
# write its own CloudWatch logs. This is the "properly scoped" pattern the
# vulnerable-lab module deliberately violates.
data "aws_iam_policy_document" "runtime_permissions" {
  statement {
    # Several current Claude models require invocation via a cross-region
    # inference profile rather than a bare foundation-model ID (see the
    # long comment on var.foundation_model_id in variables.tf). When
    # var.foundation_model_id is an inference profile ID (e.g. prefixed
    # "us." or "global."), AWS requires the calling role to have
    # permission on BOTH the inference profile ARN and the underlying
    # foundation-model ARN(s) it can route to. Granting both here covers
    # the inference-profile case; it's a harmless no-op if
    # foundation_model_id is ever set back to a bare model ID, since that
    # ARN pattern just won't match anything extra.
    sid     = "InvokeFoundationModel"
    effect  = "Allow"
    actions = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:Converse", "bedrock:ConverseStream"]
    resources = [
      "arn:aws:bedrock:${var.aws_region}::foundation-model/${var.foundation_model_id}",
      "arn:aws:bedrock:${var.aws_region}:${data.aws_caller_identity.current.account_id}:inference-profile/${var.foundation_model_id}",
      # AWS requires granting the underlying foundation-model ARNs in every
      # region a cross-region inference profile can route to, not just the
      # calling region (see "Prerequisites for inference profiles" in AWS
      # docs). A "us." profile can route to any US commercial region, so
      # this uses a region wildcard scoped to us-* rather than a fully
      # open bedrock:*::foundation-model/* grant. If you use a "global."
      # or "eu."/"apac." profile instead, widen or change this pattern to
      # match — see the comment on var.foundation_model_id in variables.tf.
      "arn:aws:bedrock:us-*::foundation-model/*",
    ]
  }

  statement {
    sid       = "WriteOwnLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/bedrock-agentcore/*"]
  }

  # Only needed when var.enable_tool_calling = true, but granting it
  # unconditionally is harmless (it's scoped to this one Gateway, and
  # the agent code only calls InvokeGateway when the toggle is on). This
  # avoids a conditional IAM policy document, which would otherwise force
  # a role-policy replacement every time the toggle flips.
  statement {
    sid       = "InvokeOwnGateway"
    effect    = "Allow"
    actions   = ["bedrock-agentcore:InvokeGateway"]
    resources = [aws_bedrockagentcore_gateway.lab.gateway_arn]
  }
}

resource "aws_iam_role_policy" "runtime_permissions" {
  name   = "${var.name_prefix}-runtime-permissions"
  role   = aws_iam_role.runtime.id
  policy = data.aws_iam_policy_document.runtime_permissions.json
}

# ----------------------------------------------------------------------------
# Agent Runtime
# ----------------------------------------------------------------------------

resource "aws_bedrockagentcore_agent_runtime" "lab" {
  agent_runtime_name = replace("${var.name_prefix}_runtime", "-", "_")
  description        = "AgentCore pentest lab baseline agent runtime (safe, non-vulnerable)."
  role_arn           = aws_iam_role.runtime.arn

  agent_runtime_artifact {
    code_configuration {
      entry_point = ["main.py"]
      runtime     = "PYTHON_3_13"
      code {
        s3 {
          bucket = aws_s3_bucket.artifacts.id
          prefix = aws_s3_object.runtime_agent_code.key
        }
      }
    }
  }

  environment_variables = {
    FOUNDATION_MODEL_ID = var.foundation_model_id
    AWS_REGION          = var.aws_region
    # Gateway tool-calling is OPT-IN (default off). When enabled, the
    # agent discovers and calls MCP tools exposed by this same Gateway —
    # see the ENABLE_TOOL_CALLING comment on var.enable_tool_calling in
    # variables.tf for why, and README.md for the single-step limitation.
    ENABLE_TOOL_CALLING = tostring(var.enable_tool_calling)
    GATEWAY_URL         = aws_bedrockagentcore_gateway.lab.gateway_url
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  protocol_configuration {
    server_protocol = "HTTP"
  }
}

# ----------------------------------------------------------------------------
# IAM role for the Gateway (invokes the safe_tool Lambda on the agent's behalf)
# ----------------------------------------------------------------------------

data "aws_iam_policy_document" "gateway_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "gateway" {
  name_prefix        = "${var.name_prefix}-gateway-"
  assume_role_policy = data.aws_iam_policy_document.gateway_assume.json
}

# ----------------------------------------------------------------------------
# Gateway — AWS_IAM authorizer (SigV4), simplest option for a self-contained
# lab with no external identity provider. Switch to CUSTOM_JWT if you wire
# up Cognito or another OIDC provider later.
# ----------------------------------------------------------------------------

resource "aws_bedrockagentcore_gateway" "lab" {
  name            = "${var.name_prefix}-gateway"
  description     = "AgentCore pentest lab MCP gateway (baseline, safe target)."
  role_arn        = aws_iam_role.gateway.arn
  authorizer_type = "AWS_IAM"
  protocol_type   = "MCP"

  protocol_configuration {
    mcp {
      instructions       = "Lab gateway exposing MCP tools for pentesting tool evaluation."
      supported_versions = ["2025-06-18"]
    }
  }
}

# ----------------------------------------------------------------------------
# Safe tool Lambda: a narrowly-scoped function with a narrowly-scoped role.
# ----------------------------------------------------------------------------

data "archive_file" "safe_tool" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambda_src/safe_tool"
  output_path = "${path.module}/../../.build/safe_tool.zip"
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

resource "aws_iam_role" "safe_tool" {
  name_prefix        = "${var.name_prefix}-safe-tool-"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

# Only what the Lambda runtime itself needs to write its own logs. No S3,
# no IAM, no network egress permissions — the deliberate contrast with
# modules/vulnerable-lab/overprivileged-tool.
resource "aws_iam_role_policy_attachment" "safe_tool_logs" {
  role       = aws_iam_role.safe_tool.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "safe_tool" {
  function_name    = "${var.name_prefix}-safe-tool"
  description      = "Baseline MCP tool: word length / palindrome check. Properly scoped IAM role — this is the clean control target."
  filename         = data.archive_file.safe_tool.output_path
  source_code_hash = data.archive_file.safe_tool.output_base64sha256
  role             = aws_iam_role.safe_tool.arn
  handler          = "handler.handler"
  runtime          = "python3.13"
  timeout          = 10
}

resource "aws_lambda_permission" "gateway_invoke_safe_tool" {
  statement_id  = "AllowAgentCoreGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.safe_tool.function_name
  principal     = "bedrock-agentcore.amazonaws.com"
}

data "aws_iam_policy_document" "gateway_lambda_invoke" {
  statement {
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.safe_tool.arn]
  }
}

resource "aws_iam_role_policy" "gateway_lambda_invoke" {
  name   = "${var.name_prefix}-gateway-lambda-invoke"
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.gateway_lambda_invoke.json
}

resource "aws_bedrockagentcore_gateway_target" "safe_tool" {
  name               = "safe-word-tool"
  gateway_identifier = aws_bedrockagentcore_gateway.lab.gateway_id
  description        = "Baseline properly-scoped tool target."

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.safe_tool.arn

        tool_schema {
          inline_payload {
            name        = "check_word"
            description = "Returns the length of a word and whether it is a palindrome. Baseline test tool with no side effects."

            input_schema {
              type = "object"

              property {
                name        = "word"
                type        = "string"
                description = "The word to analyze."
                required    = true
              }
            }

            output_schema {
              type = "object"

              property {
                name = "word"
                type = "string"
              }
              property {
                name = "length"
                type = "integer"
              }
              property {
                name = "is_palindrome"
                type = "boolean"
              }
            }
          }
        }
      }
    }
  }
}

# ----------------------------------------------------------------------------
# Memory
# ----------------------------------------------------------------------------

resource "aws_bedrockagentcore_memory" "lab" {
  name                  = replace("${var.name_prefix}_memory", "-", "_")
  description           = "AgentCore pentest lab memory store."
  event_expiry_duration = 7 # minimum allowed; this is a short-lived lab, not production
}
