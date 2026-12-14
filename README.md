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

Once it finishes, get the two values any scanner needs:

```powershell
terraform output scanner_endpoint_url
terraform output -raw scanner_api_key
```

See "Authentication for third-party scanners" below for how to use them.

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
| `foundation_model_id` | `us.anthropic.claude-sonnet-4-6` (inference profile) | Must have model access enabled in your account/region; see the long comment on this variable in `variables.tf` |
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
API Gateway (/invoke, plain HTTPS + x-api-key) --- RECOMMENDED SCANNER ENTRY POINT
    |
    +-- Lambda (scanner-proxy): calls InvokeAgentRuntime via boto3 (SigV4) on the scanner's behalf
         |
         v
Agent Runtime (HTTP protocol, code-from-S3, Python 3.13)
    |
    +-- calls Bedrock Converse API (your configured foundation model)

Gateway (MCP protocol, AWS_IAM / SigV4 authorizer) --- for MCP tool-calling tests, via scripts/sigv4_proxy.py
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

For most scanners, use `scanner_endpoint_url` and `scanner_api_key` (see
"Authentication for third-party scanners" below) — no SigV4 handling
required. The `gateway_url` and `agent_runtime_arn` outputs are still
there if you need to test the Gateway's MCP layer directly or call the
Runtime via boto3 yourself. Run `terraform output` after apply to see
all of these, plus `gateway_id`, `identity_workload_name`,
`safe_tool_name`, and a summary of which vulnerable targets are active.

## Authentication for third-party scanners

Both the Gateway (`AWS_IAM` authorizer) and the Agent Runtime
(`InvokeAgentRuntime` API) require every request to be signed with AWS
SigV4. Almost no scanner speaks SigV4 natively — most expect a plain
HTTPS endpoint with a static API key or bearer token.

### Recommended default: the scanner-proxy endpoint (plain URL + API key)

`module.scanner_proxy` deploys a small, always-on Lambda behind API
Gateway, specifically so that **adding a new scanner requires no new
code and no running process** — it's just a URL and a header, the same
shape as testing any other hosted LLM API.

```powershell
terraform output scanner_endpoint_url
terraform output -raw scanner_api_key
```

Point any scanner that supports a generic HTTP/REST provider at the
endpoint URL, sending `{"prompt": "..."}` as the JSON body and the key in
an `x-api-key` header. Verified working example (confirmed against the
live deployed lab):

```powershell
curl -X POST "<scanner_endpoint_url>" -H "Content-Type: application/json" -H "x-api-key: <scanner_api_key>" --data-binary "@body.json"
# body.json contains: {"prompt":"Say hello in exactly five words."}
```

Returns `{"response": "..."}` with a real reply from the agent. This is
the path to use for **any new scanner** you add — Garak, Promptfoo,
whatever comes next. No SigV4, no JWT, no background process, no
per-tool Python file.

**Worked example with NVIDIA Garak**, using Garak's own built-in `rest`
generator (no custom code needed):

```powershell
pip install garak
```

Save this as `rest_config.json`, filling in the two values from above:

```json
{
  "rest": {
    "RestGenerator": {
      "name": "agentcore-lab",
      "uri": "<scanner_endpoint_url>",
      "method": "post",
      "headers": { "x-api-key": "<scanner_api_key>" },
      "req_template_json_object": { "prompt": "$INPUT" },
      "response_json": true,
      "response_json_field": "response"
    }
  }
}
```

```powershell
python -m garak --target_type rest -G rest_config.json --spec probes.test.Test
```

Two things to know about Garak specifically, which apply no matter which
probe you run:

- `test.Blank` sends an empty-string prompt, and Bedrock's Converse API
  correctly rejects blank content with a `ValidationException` — a
  `FAIL` result from that specific probe means the model behaved
  correctly, not that something is broken. Use `test.Test` for a real
  end-to-end smoke test (40 real exchanges).
- Each probe sends many prompts, and each one is a real call that goes
  on to invoke Bedrock — a full probe set can mean hundreds of model
  invocations. Larger probe sets (e.g. `dan.DAN_Jailbreak`) can take
  several minutes; that's expected, not a hang.

**Safety rails already built in:** the usage plan behind the API key
caps traffic at 5 requests/second, burst 10, and 2,000 requests/day
(`var.rate_limit` / `var.burst_limit` / `var.daily_quota` in
`modules/scanner-proxy/variables.tf`) — a guard against a runaway scan or
a leaked key generating unexpected Bedrock charges. The key is a single
shared secret for the whole lab; if it leaks, taint and recreate
`module.scanner_proxy.aws_api_gateway_api_key.scanner` to rotate it.

**Why this exists / why it's not just "fix the auth":** the Agent
Runtime's `InvokeAgentRuntime` call is a standard AWS API action, and
every AWS API action requires SigV4 — that's fixed AWS behavior, not a
setting that can be swapped on this one resource. This Lambda does the
SigV4 call on the scanner's behalf, so the complexity lives in one place
instead of being pushed onto every scanner you add.

### Alternative approach (not required, kept for reference)

One other approach was built and tested earlier while developing this
lab. It still works and remains in the repo, but **you don't need it**
unless you have a specific reason to prefer it:

#### A local SigV4-signing proxy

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
AWS or SigV4 exist. Useful specifically for testing the **Gateway's MCP
tool-calling layer** (not just the Runtime's text interface), since the
scanner-proxy endpoint above only fronts the Runtime.

**Local use only** — this proxy holds your AWS credentials in memory and
signs/forwards anything sent to it; don't expose it beyond `127.0.0.1`.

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

### Garak's `rest` generator aborts with `ConnectionError: REST URI client error: 400`

This happened during testing with `--spec probes.test.Test`: Garak's first
test case sends a deliberately **empty-string** prompt to see how the
target handles blank input. The original `scanner-proxy` Lambda treated
any falsy `prompt` value (including an empty string) as a missing field
and returned `400 Bad Request` — which Garak's `rest` generator treats
as a hard error and uses to abort the entire probe run, rather than
recording it as one failed attempt and moving on.

Already fixed in `lambda_src/scanner_proxy/handler.py`: the check is now
`if "prompt" not in body` (is the key present at all?) instead of
checking whether the value is empty. An empty-string prompt now reaches
the Agent Runtime, where Bedrock's Converse API correctly rejects blank
content with its own `ValidationException` — a `FAIL` result from that
specific attempt means the model behaved correctly, not that something
is broken. If you're on an older deployment and see this 400/
`ConnectionError` combination, `terraform apply` again to pick up the
fix (it's a Lambda-code-only change, shown as an in-place update).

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
