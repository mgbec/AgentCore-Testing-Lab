# modules/agentcore-core/variables.tf

variable "name_prefix" {
  type = string
}

variable "aws_region" {
  type = string
}

variable "enable_tool_calling" {
  description = <<-EOT
    OPT-IN. When true, the Agent Runtime calls the Gateway's MCP
    tools/list at the start of each request, offers whatever tools are
    currently exposed to the model as Bedrock Converse tools, and -- if
    the model decides to use one -- executes exactly ONE tool call via
    the Gateway's tools/call, feeds the result back, and returns the
    model's final answer. This is what makes prompt-based scanners
    (Garak, Promptfoo) able to actually provoke the agent into calling
    vulnerable-lab tools like the over-privileged one or the poisoned
    tool description, instead of those only being reachable as static
    artifacts for non-LLM scanners to inspect directly.

    SINGLE-STEP LIMITATION: this agent performs at most one tool call
    per request, then answers. It does not run a multi-turn agentic loop
    (call a tool, read the result, decide to call another tool, repeat).
    Real-world multi-step tool chaining is a different and larger
    problem, and testing it well requires scoping a few things this lab
    does not attempt: a step/call budget per request, loop detection
    (the same tool being called repeatedly with no new information),
    a policy over which tool-call sequences are allowed (not just which
    individual tools), and cost/rate controls for a chain that can run
    many model+tool round trips per user request. Building a full
    agentic loop here would turn this lab into something that itself
    needs that same sandboxing and rate-limiting, well beyond what a
    teaching lab needs. See README.md for the full explanation of what
    this does and does not demonstrate.
  EOT
  type        = bool
  default     = false
}

variable "foundation_model_id" {
  type = string
}
