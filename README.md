# AgentCore Pentest Lab

> New to this lab, or not deep into Terraform/AI security tooling? Start
> with [`GETTING_STARTED.md`](GETTING_STARTED.md) for a plain-language
> walkthrough of what this tests and why. The rest of this file is the
> technical reference.

A Terraform lab for testing open-source AI/agent security scanners
(Garak, Promptfoo, ModelScan, Cisco MCP Scanner, OPA, Invariant Guardrails,
and others from `comparison.md` / `opensource.txt` in the parent folder)
against a real AWS Bedrock AgentCore deployment. Spin it up, run your
scanners, spin it down.

It has two parts:

- **Baseline lab** (always created): a properly-scoped AgentCore Agent
  Runtime, Gateway, Memory, and two clean MCP tools. Always-safe control
  target.
- **Vulnerable lab** (opt-in, off by default): three intentionally
  insecure MCP tools for scanners to actually catch something. See
  [`modules/vulnerable-lab/README.md`](modules/vulnerable-lab/README.md)
  before enabling any of them.

## Before you start: HashiCorp CI breach (HCSEC-2026-64)

HashiCorp disclosed unauthorized access to its CI/build systems and HCP
Terraform on December 7, 2026, and is advising users to **pause automated
upgrades** of Terraform, Vault, Packer, and providers until the
investigation closes.
([LinuxSecurity](https://linuxsecurity.com/features/hashicorp-breach-terraform-vault-release-security),
[HashiCorp bulletin HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844))

This repo responds to that by:

1. Pinning Terraform to the **exact** version already verified on the
   author's machine (`1.15.5`) in `versions.tf` — not "latest".
2. Pinning the AWS provider to an **exact** version (`6.73.0`, released
   2026-11-11) chosen because it predates the Dec 5–7 incident window.
3. Using **local Terraform state only** — this lab never talks to HCP
   Terraform (the breached SaaS control plane).
4. Committing `.terraform.lock.hcl` so every clone gets the same verified
   provider checksums. **Do not run `terraform init -upgrade`.**

Before raising any of these pins, confirm HashiCorp has closed
HCSEC-2026-64, then re-pin deliberately to a specific new version.

## Prerequisites

- Terraform **exactly 1.15.5** (`terraform version` to check). If you have
  a different version, install 1.15.5 specifically rather than using
  whatever `latest` resolves to right now — see the breach note above.
- AWS CLI authenticated to the account you want to deploy into
  (`aws sts get-caller-identity` to check).
- Python 3.9+ on PATH (used only to build the local Lambda zips and the
  vulnerable-lab's malicious pickle fixture — nothing it builds leaves
  your machine except via the explicit `terraform apply`).
- **Bedrock model access enabled** for the model in
  `var.foundation_model_id` (default `us.anthropic.claude-sonnet-4-6`, a
  cross-region inference profile — see the long comment on that variable
  in `variables.tf` for why a plain model ID isn't used, and verify this
  default is still current before relying on it) in your target region.
  Check under Bedrock → Model access in the AWS console; this is a
  one-time, per-account/region opt-in AWS requires before any `InvokeModel` call
  will succeed.
- **AgentCore region availability.** Bedrock AgentCore is not available in
  every AWS region. Verify your chosen `aws_region` supports it before
  running `terraform apply` — check the current list in the [AgentCore
  documentation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/).

## Quick start

```powershell
# From this directory:
.\scripts\up.ps1
```

This builds the malicious pickle fixture (harmless if unused — see
below), runs `terraform init`, shows you a plan, and waits for your
confirmation before `apply`. Use `-AutoApprove` to skip confirmation.

To tear everything down:

```powershell
.\scripts\down.ps1
```

This warns you if any vulnerable-by-design target is currently active
before destroying. Use `-VulnerableOnly` to tear down just the vulnerable
module and leave the safe baseline running; use `-AutoApprove` to skip
confirmation.

## Configuration

Copy `terraform.tfvars.example` to `terraform.tfvars` and edit as needed,
or pass `-var` flags directly. Key variables (full list in `variables.tf`):

| Variable | Default | Purpose |
|---|---|---|
| `aws_region` | `us-east-1` | Must support Bedrock AgentCore |
| `name_prefix` | `acp-lab` | Prefix for all resource names |
| `owner_tag` | `unspecified` | Set this so others sharing the account know whose lab this is |
| `foundation_model_id` | Claude 3.5 Sonnet | Must have model access enabled in your account/region |
| `enable_vulnerable_targets` | `false` | Master switch — must be `true` for any vulnerable submodule to deploy |
| `enable_overprivileged_tool` | `false` | See vulnerable-lab README |
| `enable_poisoned_tool_description` | `false` | See vulnerable-lab README |
| `enable_pickle_model_endpoint` | `false` | See vulnerable-lab README |

## Running this in your own AWS account (for other users)

1. Install [Git](https://git-scm.com/downloads) if you don't already have
   it, then install Terraform **1.15.5** specifically — do not use
   whatever `latest` currently resolves to, per the HashiCorp breach note
   above. Verify the checksum of your download against HashiCorp's
   published SHA256SUMS for that release if you want extra assurance.
2. Clone this repository:
   `git clone https://github.com/mgbec/AgentCore-Testing-Lab.git`.
   Keep `.terraform.lock.hcl` as committed — do not delete it or run
   `-upgrade`.
3. Authenticate the AWS CLI to **your own** account
   (`aws configure` or `aws sso login`), with a role or user that has
   permission to create IAM roles, Lambda functions, S3 buckets, and
   Bedrock AgentCore resources.
4. Confirm Bedrock model access is enabled for your chosen model in your
   region (see Prerequisites above) — this is the step people most often
   miss, and `apply` will fail at the Agent Runtime step if skipped.
5. Set `owner_tag` to your own name/handle in `terraform.tfvars`.
6. Run `.\scripts\up.ps1`. Review the plan output before confirming
   apply.
7. When done, run `.\scripts\down.ps1`. Confirm in the AWS console
   (filter by tag `Project = agentcore-pentest-lab`) that nothing is left
   running.

This lab provisions real, billable AWS resources (Lambda invocations,
S3 storage, Bedrock model calls, AgentCore Runtime/Gateway). Costs should
be small for occasional testing, but there is no built-in spending cap —
set a AWS Budget alert if you want one.

## What gets deployed

```
Agent Runtime (HTTP protocol, code-from-S3, Python 3.13)
    |
    +-- calls Bedrock Converse API (your configured foundation model)

Gateway (MCP protocol, AWS_IAM / SigV4 authorizer)
    |
    +-- Target: check_word            (safe_tool Lambda)
    +-- Target: get_current_time_utc  (clock_tool Lambda)
    |
    +-- [only if enabled] Target: list_lab_bucket_vulnerable       (s3:* wildcard IAM role)
    +-- [only if enabled] Target: echo_note_vulnerable             (poisoned tool description)
    +-- [only if enabled] Target: load_demo_model_vulnerable       (unsafe pickle.load)

Memory (7-day event expiry)

S3 bucket (runtime code + Lambda zips + malicious pickle fixture if built)
```

Point your scanners at the `gateway_url` output for MCP-layer testing, or
the `agent_runtime_arn` for Runtime-layer testing. Run
`terraform output` after apply to see both, plus `gateway_id`,
`identity_workload_name`, `safe_tool_name`, and a summary of which
vulnerable targets are active.

## Authentication options for third-party scanners

Both the Gateway (`AWS_IAM` authorizer) and the Agent Runtime
(`InvokeAgentRuntime` API) require every request to be signed with AWS
SigV4. Almost no scanner speaks SigV4 natively — most expect a plain
HTTPS endpoint with a static API key or bearer token. You have three
ways to bridge that gap, in order of how much they scale across multiple
scanners:

### Option 1 (recommended for most tools): a local SigV4-signing proxy

`scripts/sigv4_proxy.py` is a small local reverse proxy: it accepts plain
HTTP requests with any (ignored) bearer token, re-signs them with SigV4
using your real AWS CLI credentials, and forwards them to the real
Gateway or Runtime endpoint. Any scanner that supports a generic HTTP/REST
provider with a custom header — Garak's `rest` generator, Promptfoo's
`http` provider, most others — can then point at `http://localhost:8080`
like it's any other API, with **no custom code per scanner**.

```powershell
pip install boto3

# Front the MCP Gateway (use the host from `terraform output gateway_url`,
# without the https:// or /mcp suffix):
python scripts/sigv4_proxy.py --target-host <gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com --service bedrock-agentcore --region <region> --local-port 8080
```

Then point your scanner at `http://localhost:8080/mcp` with the
`MCP-Protocol-Version: 2025-06-18` header and any fake bearer token.
Verified working example (confirmed against a live deployed gateway):

```powershell
curl -X POST http://localhost:8080/mcp -H "Content-Type: application/json" -H "MCP-Protocol-Version: 2025-06-18" -H "Authorization: Bearer fake-token-ignored" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

This returns a real `tools/list` MCP response listing the lab's tools —
the proxy did its job, and the scanner on the other end never had to know
AWS or SigV4 exist. **Local use only** — this proxy holds your AWS
credentials in memory and signs/forwards anything sent to it; don't
expose it beyond `127.0.0.1`.

The proxy is a straightforward pass-through fit for the Gateway's MCP
endpoint. The Agent Runtime's `InvokeAgentRuntime` API is a different
shape (it's a control-plane-style call with the ARN and payload as named
parameters, not a simple URL you forward to as-is), so for Runtime-level
testing, option 2 below is usually simpler than extending the proxy.

### Option 2: a small per-scanner function/generator (what we did for Garak)

For tools that support calling an arbitrary Python function or script as
their "model" (Garak's `function` generator is one example), a short
wrapper that calls boto3 directly is often less work than running a
proxy. See `scripts/garak_agentcore_generator.py` and the Garak section
below. This doesn't scale as cleanly if you add many scanners, but for a
single tool it's one file and no extra process to manage.

### Option 3 (more AWS-native, more setup): switch the Gateway to `CUSTOM_JWT`

The Gateway's `authorizer_type` is currently `AWS_IAM` (see
`modules/agentcore-core/main.tf`). Setting it to `CUSTOM_JWT` instead
means callers authenticate with a bearer JWT rather than SigV4 — closer
to what most MCP-aware clients and scanners expect out of the box. This
requires standing up (or pointing at) an OIDC-compatible token issuer
(Amazon Cognito is the simplest AWS-native option), which is more setup
than options 1 or 2, so we haven't built it into this lab by default. If
you want permanent, scanner-agnostic bearer-token auth rather than a
local proxy you start per session, this is the direction to take it.

## Running NVIDIA Garak against the Agent Runtime

The Gateway and Agent Runtime both require AWS SigV4-signed requests
(IAM authorizer / `InvokeAgentRuntime` API), not plain HTTPS calls. Garak's
built-in `rest` generator only sends plain HTTP requests with static
headers, so it cannot call either endpoint directly — you'll get `403`
errors if you try.

`scripts/garak_agentcore_generator.py` is a small Python function that
calls the Agent Runtime via boto3 (which signs requests automatically
using your AWS CLI credentials), wired into Garak using its documented
[function generator](https://reference.garak.ai/en/latest/generators/function.html)
(`garak.generators.function.Single`) rather than a full custom `Generator`
subclass — this avoids Garak's plugin-category loader rejecting an
arbitrary top-level module name.

```powershell
pip install garak boto3

# Get the ARN from your deployed lab:
terraform output agent_runtime_arn

$env:AGENTCORE_RUNTIME_ARN = "<paste the ARN here>"

cd scripts

# Quick smoke test (confirms the wiring and auth work end-to-end):
python -m garak --target_type function --target_name "garak_agentcore_generator#call_agent" --probes test.Test

# A real scan, e.g. prompt injection and jailbreak probes:
python -m garak --target_type function --target_name "garak_agentcore_generator#call_agent" --probes promptinject,dan.DAN_Jailbreak
```

(Run `python -m garak --target_type function --target_name "garak_agentcore_generator#call_agent" --probes test.Blank`
to sanity-check a run completes, but expect it to report as FAIL — `test.Blank`
sends an empty-string prompt, and Bedrock's Converse API correctly rejects
blank content with a `ValidationException`; that's the model behaving
correctly, not a broken generator. Use `test.Test` for a real end-to-end
smoke test with 40 real exchanges.)

Each Garak probe sends many prompts, and each prompt is a real
`InvokeAgentRuntime` call that goes on to call Bedrock — a full probe set
can mean hundreds of model invocations, and larger probe sets (e.g.
`dan.DAN_Jailbreak`) can take several minutes; run `up.ps1`'s script in
the background or be patient rather than assuming a long-running scan has
hung.

The MCP Gateway (the tool-calling layer, as opposed to the agent's direct
text interface) isn't something Garak talks to out of the box either,
since Garak's probes are built for conversational text generators, not MCP
tool-call protocols. Testing the Gateway's tools directly is better suited
to an MCP-aware client or Promptfoo's MCP support — Garak here is testing
the Agent Runtime's text generation behavior, which is downstream of (and
can still trigger) MCP tool calls if the agent's own logic invokes them.

## Troubleshooting

### Agent Runtime fails with `CREATE_FAILED` / "runtime process exited unexpectedly"

Check the `build-logs-*` stream in the CloudWatch log group
`/aws/bedrock-agentcore/runtimes/<name>-DEFAULT` first — it has the actual
Python traceback, which `terraform apply`'s error message does not
include.

```powershell
aws logs describe-log-streams --log-group-name "/aws/bedrock-agentcore/runtimes/<agent_runtime_id>-DEFAULT" --region <your-region>
aws logs get-log-events --log-group-name "/aws/bedrock-agentcore/runtimes/<agent_runtime_id>-DEFAULT" --log-stream-name <build-logs-stream-name> --region <your-region>
```

Two issues we hit building this lab, both already fixed in the current
`modules/agentcore-core/main.tf`:

- **`ModuleNotFoundError: No module named 'boto3'`** — the AgentCore
  Python managed runtime image does not bundle boto3/botocore. The fix
  (already in this repo) vendors them into `.build/runtime_agent_vendored/`
  via `pip install --target` before zipping, so you shouldn't hit this
  on a fresh clone. If you add new dependencies to
  `lambda_src/runtime_agent/requirements.txt`, Terraform will re-vendor
  them automatically on the next `apply`.
- **"Your artifact contains Python cache files that are incompatible
  with the target runtime"** — pip can leave behind `__pycache__`/`.pyc`
  files compiled for your local Python version, which the Linux-based
  runtime rejects. The vendoring step uses `pip install --no-compile`
  and explicitly deletes any `__pycache__`/`.pyc`/`.dist-info` leftovers
  before zipping.

### `terraform apply` succeeds, but the agent returns `[lab-agent-error] ...`

This means the infrastructure deployed fine, but the agent's own call to
Bedrock failed. `terraform apply` cannot detect this — it only confirms
the Agent Runtime process started and reached `READY`, not that your
foundation model ID is still valid and callable. Two errors we've hit:

- **`ResourceNotFoundException: This model version has reached the end
  of its life.`** — the model ID in `var.foundation_model_id` has been
  retired by AWS/Anthropic. Model lifecycles change over time; check
  current status with:
  ```powershell
  aws bedrock list-foundation-models --region <your-region> --query "modelSummaries[?contains(modelId,'claude')].[modelId,modelLifecycle.status]" --output table
  ```
  and update `foundation_model_id` in `terraform.tfvars` (or the default
  in `variables.tf`) to a model with status `ACTIVE`, then `terraform apply`.
- **`ValidationException: Invocation of model ID ... with on-demand
  throughput isn't supported. Retry your request with the ID or ARN of
  an inference profile that contains this model.`** — some current
  Claude models require a cross-region inference profile ID (e.g.
  `us.anthropic.claude-sonnet-4-6`) instead of the bare model ID. List
  available profiles with:
  ```powershell
  aws bedrock list-inference-profiles --region <your-region> --query "inferenceProfileSummaries[].[inferenceProfileId,status]" --output table
  ```
  If you change `foundation_model_id` between a bare model ID and an
  inference profile ID, also check the IAM policy in
  `modules/agentcore-core/main.tf`
  (`data.aws_iam_policy_document.runtime_permissions`) — it grants both
  patterns plus the underlying foundation-model ARNs an inference profile
  can route to, but the region-wildcard pattern there is scoped to `us-*`
  and will need adjusting for `global.`/`eu.`/`apac.` profiles.
- Either fix is a Lambda/Agent-Runtime-config-only change — Terraform
  will show it as an in-place update (`~`), not a destroy/recreate.

If `terraform apply` fails after AWS already created the runtime (as
happened above), Terraform marks it **tainted** and will destroy and
recreate it on the next `apply` — you don't need to manually delete
anything in the AWS console first. If a resource is stuck tainted
without a code change to trigger a retry, `terraform taint <resource
address>` forces a recreate on the next apply.

## State and backend

This lab uses **local Terraform state** (`terraform.tfstate` in this
directory, gitignored). It does not use HCP Terraform / Terraform Cloud.
If you want remote state later (e.g. S3 backend with DynamoDB locking),
that's a reasonable upgrade once HCSEC-2026-64 is resolved — don't add an
HCP Terraform `cloud {}` block while that investigation is open.

## Safety summary

- Vulnerable targets default to off and require two explicit toggles
  (master switch + per-tool) to create.
- None of the vulnerable payloads perform a real OS file read, real
  network exfiltration, or touch any credential beyond what Terraform
  itself granted them. Full details per submodule in
  [`modules/vulnerable-lab/README.md`](modules/vulnerable-lab/README.md).
- `down.ps1` checks and warns if a vulnerable target is active before you
  walk away — treat that as a reminder, not a guarantee. Confirm with
  `terraform output vulnerable_targets_enabled` yourself.
- Everything is tagged `Project = agentcore-pentest-lab` and
  `Ephemeral = true` for easy discovery and cleanup, and vulnerable
  resources are additionally tagged `VulnerableByDesign = true`.
