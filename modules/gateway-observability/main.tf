# modules/gateway-observability/main.tf
#
# Opt-in CloudWatch log delivery for the Gateway's APPLICATION_LOGS
# (tools/list, tools/call request/response bodies, trace/span IDs).
#
# WHY THIS EXISTS: by default, AgentCore does NOT configure a log
# destination for Gateway or Memory resources -- unlike the Agent
# Runtime, which gets a CloudWatch log group automatically. Without this
# module, there is nowhere to actually SEE what the Gateway did -- which
# tool was called, with what arguments, and what it returned -- short of
# re-deriving it from the Agent Runtime's own response text.
#
# This uses the generic AWS CloudWatch Logs "vended logs" delivery
# pipeline (the same mechanism S3 access logs, Route53 query logs, etc.
# use), wired to this Gateway specifically via its ARN. Confirmed
# working end-to-end against this lab's live Gateway during development:
# a real `tools/list` call appeared in the delivered log group within
# about a minute, as structured JSON with the full request/response body,
# trace_id, and span_id.
#
# NOTE ON log_type: AWS's PutDeliverySource API only accepts
# APPLICATION_LOGS, TRACES, or USAGE_LOGS for this resource type
# (confirmed by calling the real API with a deliberately wrong value and
# reading its own ValidationException) -- this module uses
# APPLICATION_LOGS, which is what carries the tools/list and tools/call
# request/response bodies. TRACES and USAGE_LOGS are different, narrower
# data (OpenTelemetry spans; aggregate usage counters) and are not wired
# up here.

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/${var.gateway_id}"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_delivery_source" "gateway" {
  name         = "${var.name_prefix}-gateway-delivery-source"
  resource_arn = var.gateway_arn
  log_type     = "APPLICATION_LOGS"
}

resource "aws_cloudwatch_log_delivery_destination" "gateway" {
  name                      = "${var.name_prefix}-gateway-delivery-dest"
  delivery_destination_type = "CWL"

  delivery_destination_configuration {
    destination_resource_arn = aws_cloudwatch_log_group.gateway.arn
  }
}

resource "aws_cloudwatch_log_delivery" "gateway" {
  delivery_source_name     = aws_cloudwatch_log_delivery_source.gateway.name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.gateway.arn
}
