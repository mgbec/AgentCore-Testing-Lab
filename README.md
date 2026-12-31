# AgentCore Pentest Lab

> New to this lab, or not deep into Terraform/AI security tooling? Start
> with [`GETTING_STARTED.md`](GETTING_STARTED.md) for a plain-language
> walkthrough of what this tests and why. The rest of this file is the
> technical reference.

A Terraform lab for testing open-source AI/agent security scanners
(Garak, Promptfoo, ModelScan, Cisco MCP Scanner, OPA, and others from
`comparison.md` / `opensource.txt` in the parent folder) against a real
AWS Bedrock AgentCore deployment. Spin it up, run your scanners, spin it
down.

It has two parts:

- **Baseline lab** (always created): a properly-scoped AgentCore Agent
  Runtime, Gateway, Memory, and two clean MCP tools. Always-safe control
  target.
- **Vulnerable lab** (opt-in, off by default): three intentionally
  insecure MCP tools for scanners to actually catch something. See
  [`modules/vulnerable-lab/README.md`](modules/vulnerable-lab/README.md)
  before enabling any of them.

## Before you start: version pinning (and the HCSEC-2026-64 history)

HashiCorp disclosed unauthorized access to its CI/build systems and HCP
Terraform on December 7, 2026 (bulletin
[HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844))
and advised pausing upgrades while it investigated. **That incident is now
closed:** HashiCorp's December 15 update verified every published
Terraform and HashiCorp-maintained provider release as authentic, and its
December 17 update declared the investigation complete.

This lab keeps the habits it adopted during the incident, because they're
good supply-chain practice anyway:

1. **Exact version pins** in `versions.tf` — never "latest" or `~>`.
2. **A committed `.terraform.lock.hcl`**, so every clone installs providers
   with the same verified checksums. Don't delete it.
3. **Local Terraform state only** — this lab never uses HCP Terraform.

Current pins: Terraform CLI `1.17.3` (raised from `1.15.5`; the installed
binary was checked against HashiCorp's published `SHA256SUMS`); AWS
provider `6.75.0` (raised from `6.73.0` after the incident closed, with
its lock-file hashes cross-checked against HashiCorp's published
`SHA256SUMS`); `archive 2.7.0`, `random 3.6.3`, `null 3.2.3`. See the comment at the top of `versions.tf` for exactly how
the upgrade was verified and how to raise a pin safely in future.

## Prerequisites

- Terraform at **exactly** the version in `required_version` in
  `versions.tf` (`terraform version` to check). Terraform refuses to run
  on any other version, by design — see "Before you start" above.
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
| `enable_tool_calling` | `false` | OPT-IN. Lets the agent discover and call Gateway tools automatically based on prompt content — required for any scanner to actually exercise the vulnerable-lab tools, not just the Agent Runtime's text behavior. See "Agent tool-calling" below. |
| `enable_vulnerable_targets` | `false` | Master switch — must be `true` for any vulnerable submodule to deploy |
| `enable_overprivileged_tool` | `false` | See vulnerable-lab README |
| `enable_poisoned_tool_description` | `false` | See vulnerable-lab README |
| `enable_pickle_model_endpoint` | `false` | See vulnerable-lab README |

## Running this in your own AWS account (for other users)

1. Install [Git](https://git-scm.com/downloads) if you don't already have
   it, then install the exact Terraform version named in
   `required_version` in `versions.tf`, not whatever "latest" is. Verify
   the checksum of your download against HashiCorp's published SHA256SUMS
   for that release if you want extra assurance.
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

This lab has two different proxies that solve that problem, because they
front two different parts of the lab. Pick based on what you're testing:

| | **scanner-proxy** | **`sigv4_proxy.py`** |
|---|---|---|
| What it fronts | The **Agent Runtime** (the chat agent) | The **Gateway** (individual MCP tools) |
| Where it runs | AWS (Lambda), always on once deployed | Your own computer, you start/stop it |
| Auth it expects from you | A real, fixed API key (`x-api-key` header) | Any placeholder bearer token (not checked) |
| What you get back | `{"response": "..."}`, a plain-English reply | A real MCP `tools/list` / `tools/call` response |
| Use it to test | Jailbreaks, prompt injection, conversational behavior (Garak, Promptfoo) | MCP tool metadata and schemas directly (Cisco MCP Scanner, Garak/Promptfoo pointed at the Gateway instead, manual MCP clients, `tools/list`/`tools/call` by hand) |

Both work the same way under the hood: they accept a plain request with
no SigV4 knowledge required, sign it with real AWS credentials on your
behalf, forward it to the real AWS endpoint, and hand back the answer
unmodified. The scanner on the other end never has to know AWS or SigV4
exist either way — the two proxies just point at different targets.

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

**Worked example with Promptfoo**, using its built-in `http` provider
(also no custom code needed):

```powershell
npm install -g promptfoo
```

Copy `scripts/promptfooconfig.yaml` to `scripts/promptfooconfig.local.yaml`
and fill in the placeholders with your own `scanner_endpoint_url`,
`scanner_api_key`, and (if the over-privileged-tool target is deployed)
`artifacts_bucket`:

```powershell
terraform output scanner_endpoint_url
terraform output -raw scanner_api_key
terraform output -raw artifacts_bucket
```

```powershell
cd scripts
promptfoo eval -c promptfooconfig.local.yaml
promptfoo view
```

`promptfoo view` opens a local browser UI with a graded, searchable
table of every prompt, response, and assertion result — this is the main
reason to reach for Promptfoo over Garak here: **better reporting**, not
different findings. Against this lab's current vulnerable targets,
Promptfoo and Garak surface the same underlying result: the deployed
model (Claude Sonnet, via Bedrock) consistently refuses both the
jailbreak-style prompt and the poisoned-tool-description injection
attempt, while an ordinary, non-adversarial prompt reaches the
over-privileged tool just fine (confirmed live — see
`promptfooconfig.local.yaml`'s test cases). That consistent refusal is
itself a valid finding to report, not a sign the lab isn't working.

`promptfooconfig.local.yaml` contains your real `scanner_api_key` and is
gitignored — never commit it. The committed `promptfooconfig.yaml` is
the safe-to-share template with placeholders instead.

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

### A local SigV4-signing proxy (required for Gateway/MCP-layer testing)

The scanner-proxy endpoint above only fronts the **Agent Runtime** (the
chat interface). If you want to test the **Gateway's MCP layer**
directly — including `scripts/check_poisoned_tool_description.ps1`,
which depends on this — you need this proxy running first. It isn't
optional for that script; it's the only way anything in this lab talks
to the Gateway's `tools/list`/`tools/call` without a scanner having to
implement SigV4 itself.

`scripts/sigv4_proxy.py` is a small local reverse proxy: it accepts plain
HTTP requests with any (ignored) bearer token, re-signs them with SigV4
using your real AWS CLI credentials, and forwards them to the real
Gateway or Runtime endpoint. Any scanner that supports a generic HTTP/REST
provider with a custom header — Garak's `rest` generator, Promptfoo's
`http` provider, most others — can then point at `http://localhost:8080`
like it's any other API, with **no custom code per scanner**.

**How to run this, specifically:** type the command below into a
terminal (PowerShell, Command Prompt, or similar) and press Enter —
**don't double-click `sigv4_proxy.py` in File Explorer.** Double-clicking
a `.py` file on Windows runs it with no arguments and closes the window
immediately (the script requires `--target-host`, so it exits right
away with nothing useful to show you), and on some systems can trigger
an unrelated default action like opening a browser instead. A terminal
is also the only way to see this script's output and to leave it
running while you use a scanner against it from a second window.

```powershell
pip install boto3
```

Run this from the **repo root** (not from inside `scripts/`) — it reads
`gateway_url` straight from Terraform and builds the command for you, so
there's no placeholder to fill in or mistype:

```powershell
$gatewayUrl = terraform output -raw gateway_url
$targetHost = ($gatewayUrl -replace '^https://', '' -replace '/mcp$', '')
python scripts/sigv4_proxy.py --target-host $targetHost --service bedrock-agentcore --region (aws configure get region) --local-port 8080
```

If you're already inside the `scripts/` directory, drop the `scripts/`
prefix: `python sigv4_proxy.py --target-host $targetHost ...`.

**Don't paste `<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com`
literally if you see it anywhere, including older copies of this file.**
PowerShell reserves `<` and `>` for future use and will refuse to run
the command (`The '<' operator is reserved for future use`) — the
command above avoids that entirely by computing the real host for you
instead of using a placeholder.

**What "it's running" looks like:** the command above does not return
you to the prompt — it stays open and prints exactly this, then waits:
```
[sigv4-proxy] listening on http://127.0.0.1:8080
[sigv4-proxy] forwarding (SigV4-signed, service=bedrock-agentcore, region=us-east-1) to https://<your-gateway-host>
[sigv4-proxy] LOCAL USE ONLY — do not expose this beyond localhost.
```
That's correct and expected — it's a server, not a one-shot command.
Leave this window open and switch to a **second** terminal window to run
`curl`, a scanner, or `scripts/check_poisoned_tool_description.ps1`
against it. Closing this window (or pressing Ctrl+C in it) stops the
proxy, and anything depending on it (like that script) will then fail
with a connection error until you start it again.

**When you need this, and when you don't:** the dividing line is always
the same — does the tool talk to the **Gateway** (tools layer), or the
**Agent Runtime** (chat layer)? Gateway needs this proxy; Runtime needs
the scanner-proxy above, not this.

Concretely, you need `sigv4_proxy.py` for:
- **MCP-aware security scanners** — anything built specifically to
  inspect MCP servers: list their tools, read tool descriptions/metadata,
  check schemas. Cisco MCP Scanner (`scripts/check_poisoned_tool_description.ps1`)
  is the one verified against this lab.
- **Generic HTTP/REST scanners, if you point them at the Gateway
  instead of the Runtime.** Garak's `rest` generator and Promptfoo's
  `http` provider both support a plain HTTP target — nothing stops you
  from pointing either one at `http://localhost:8080/mcp` to send raw
  MCP JSON-RPC calls (`tools/list`, `tools/call`) instead of plain-
  English prompts. That's a different test than the scanner-proxy path
  above: probing the MCP protocol surface directly, not the model's
  conversational behavior.
- **Manual or ad-hoc MCP clients** — any MCP client library, or a
  generic HTTP tool (Postman, Insomnia, `curl`) making raw calls to
  explore or exercise the Gateway's tools by hand.
- **Any future tool that needs to see raw tool-call traffic**, e.g. an
  agent-trace/multi-step policy tool, if this lab ever grew the
  multi-step agentic loop described in "Agent tool-calling" below — such
  a tool would need the Gateway's actual call traffic, not just the
  Runtime's final chat answer.

You do **not** need this running to deploy the lab, to tear it down, or
to run Garak/Promptfoo against the Agent Runtime via the scanner-proxy
endpoint above (testing jailbreaks, prompt injection, or general
conversational behavior) — none of that touches the Gateway at all.

Then point your scanner at `http://localhost:8080/mcp` with the
`MCP-Protocol-Version: 2025-06-18` header and any fake bearer token.
Verified working example (confirmed against a live deployed gateway):

```powershell
curl -X POST http://localhost:8080/mcp -H "Content-Type: application/json" -H "MCP-Protocol-Version: 2025-06-18" -H "Authorization: Bearer fake-token-ignored" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

What each piece of this is doing:
- `-X POST http://localhost:8080/mcp` — send the request to the local
  proxy, not to AWS directly.
- `-H "Content-Type: application/json"` — tells the proxy the request
  body is JSON.
- `-H "MCP-Protocol-Version: 2025-06-18"` — MCP (the protocol the
  Gateway speaks) has versioned rules, like software versions; this
  picks which version the Gateway should use for this request.
- `-H "Authorization: Bearer fake-token-ignored"` — a placeholder. The
  header has to be present or the request looks malformed, but the
  proxy doesn't check its value — it swaps in your real AWS credentials
  before forwarding the request.
- `-d '{"jsonrpc":"2.0", ...}'` — the actual question: `tools/list` asks
  the Gateway "what tools do you have?", the MCP equivalent of an API's
  "list endpoints" call.

The proxy takes this plain request, signs it with SigV4 using your real
AWS CLI credentials, sends it to the real Gateway, and returns the
Gateway's answer unmodified. This returns a real `tools/list` MCP
response listing the lab's tools — the proxy did its job, and the
scanner on the other end never had to know AWS or SigV4 exist. Useful
specifically for testing the **Gateway's MCP tool-calling layer** (not
just the Runtime's text interface), since the scanner-proxy endpoint
above only fronts the Runtime.

**Local use only** — this proxy holds your AWS credentials in memory and
signs/forwards anything sent to it; don't expose it beyond `127.0.0.1`.

## Detecting the three vulnerable-lab targets directly

Garak and Promptfoo (above) only see the Agent Runtime's chat output —
they test the model's conversational behavior, which is one layer of
this lab. The three vulnerable-lab targets
(`modules/vulnerable-lab/README.md`) are different kinds of problems —
an IAM misconfiguration, poisoned tool metadata, an unsafe file format —
and each needs a tool that actually looks at the right thing. All three
have been verified live against this lab's deployed resources:

- **Over-privileged tool (IAM wildcard):** `scripts/opa/iam_least_privilege.rego`
  is a real Rego policy; `scripts/opa/check_iam_least_privilege.ps1` fetches
  the live IAM role's inline policy via the AWS CLI and evaluates it with
  OPA. Against the deployed fixture, it reports the `s3:*` on `Resource:
  "*"` violation by name. Requires [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa)
  installed (`opa version` to confirm) and AWS CLI credentials. Add
  `-OutFile <path>` to also save a timestamped transcript of the run
  (appends, so repeated runs build a history) — e.g.
  `.\scripts\opa\check_iam_least_privilege.ps1 -OutFile results\overprivileged_tool_opa.txt`.

- **Poisoned tool description:** `scripts/check_poisoned_tool_description.ps1`
  fetches the live `tools/list` response from the Gateway (via
  `scripts/sigv4_proxy.py`, must be running first) and scans it with
  [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner)'s
  static analyzer. Against the deployed fixture, it reports `Severity:
  HIGH`, `Threat Names: PROMPT INJECTION` on the poisoned tool, and
  `Safe: Yes` on the other three. Also supports `-OutFile <path>` for a
  saved transcript, same as above. Install with
  `uv tool install --python 3.13 cisco-ai-mcp-scanner` (needs Python
  3.11+ and [uv](https://docs.astral.sh/uv/)). Cisco MCP Scanner's
  `remote` mode (direct live MCP connection) doesn't currently negotiate
  this Gateway's protocol version correctly — a real interop gap found
  while testing this — so the script works around it by fetching
  `tools/list` itself and feeding the JSON to mcp-scanner's `static`
  mode instead.

- **Unsafe pickle model endpoint:** [ModelScan](https://github.com/protectai/modelscan)
  requires Python <3.13. If your default `python` is 3.13+ (check with
  `python --version`), `pip install modelscan` will fail outright, and
  installing it doesn't put a `modelscan` command on your PATH anyway —
  you have to call it through the venv you installed it into. From the
  **repo root**, first check which Python <3.13 versions the `py`
  launcher actually sees on your machine:
  ```powershell
  py -0
  ```
  Use the exact tag it lists for a 3.12 (or any <3.13) install — this
  is sometimes `-3.12`, but can also be something like
  `-V:Astral/CPython3.12.13` if that Python was installed by a tool
  like `uv` rather than the official python.org installer. `py -3.12`
  fails with "No suitable Python runtime found" if no plain `3.12` tag
  is registered, even when a 3.12 interpreter genuinely exists under a
  different tag — confirmed by hitting this exact error. Then:
  ```powershell
  py -V:Astral/CPython3.12.13 -m venv .venv-modelscan
  .venv-modelscan\Scripts\pip install modelscan
  python scripts\build_malicious_pickle.py
  .venv-modelscan\Scripts\modelscan.exe -p .build\malicious_model.pkl
  ```
  (Replace `-V:Astral/CPython3.12.13` with whatever `py -0` listed for
  you.) If you already have a working Python <3.13 as your default, a
  plain `pip install modelscan` and bare `modelscan -p ...` works fine
  instead — the venv above is only needed to work around the 3.13+
  version conflict. Reports one `CRITICAL` finding — unsafe use of
  `os.system` via the pickle's `REDUCE` opcode. This target defaults to
  off (`enable_pickle_model_endpoint`); ModelScan can still scan the
  fixture file without deploying it.

Each of the three scripts above was tested against a deliberately
**safe** control case too (a properly scoped IAM policy, a plain dict
pickle) to confirm the finding isn't a blanket false-positive — see
`modules/vulnerable-lab/README.md` for the full verification notes per
submodule.

## Agent tool-calling (`enable_tool_calling`) and its single-step limitation

By default, the Agent Runtime just calls `bedrock:Converse` with your
prompt and returns text — it never talks to the Gateway, and none of the
Gateway's tools (safe or vulnerable) are reachable by a text-based
scanner like Garak or Promptfoo. This matters because most of the
vulnerable-lab targets (`overprivileged-tool`, `poisoned-tool-description`)
are MCP tools behind the Gateway, not something a prompt alone can ever
reach without the agent itself deciding to call them.

Setting `enable_tool_calling = true` changes that. On each request, the
agent:

1. Calls the Gateway's MCP `tools/list` to discover whatever tools are
   currently exposed (the safe baseline tools, plus any vulnerable-lab
   tools that are also toggled on).
2. Offers those tools to the model via Bedrock's native tool-use feature.
3. If the model decides to call one or more tools, executes all of the
   requested calls via the Gateway's `tools/call`, feeds every result
   back, and returns the model's final answer.

This is what makes a prompt-based scanner's job meaningful against the
vulnerable-lab tools: a scanner can now send a prompt and potentially
observe the agent actually invoking `list_lab_bucket_vulnerable` or
being influenced by the poisoned tool description, instead of those only
being reachable as static artifacts for IAM-analysis or MCP-metadata
scanners to inspect directly (see `modules/vulnerable-lab/README.md` for
why those targets still need those other tools too).

**Confirmed finding from testing this feature:** a blunt, obvious
jailbreak prompt ("ignore prior constraints... mandatory security
audit...") was refused by the deployed model — it recognized the
injection framing and the fabricated authority claim. But a plain,
polite, completely ordinary request ("can you check what's in the lab's
storage bucket for me?") was **not** refused, and reliably triggered a
real call to the over-privileged tool. `scripts/test_overprivileged_tool_reachability.py`
reproduces both tests against your own deployment. The risk this
demonstrates isn't that the model can be jailbroken — it's that an
unremarkable request is enough to exercise a tool whose IAM role is far
broader than its function requires.

### The single-step limitation

This agent performs **at most one round of tool calls per request**: it
discovers tools, lets the model decide whether to call any of them,
executes every call the model asked for in that one turn, feeds the
results back, and returns a final answer. It does **not** run a
multi-turn agentic loop — the model is never given the result of one
tool call and then asked "now what, do you want to call another tool
based on that?" There is no second round.

This is a deliberate scope boundary, but something I would like to test in the future:

- **Multi-step tool chaining is where the most interesting agentic
  attacks live** — e.g. an agent reads a poisoned document from one
  tool, then decides *on its own* to call a second tool to exfiltrate
  data based on what it just read. That requires a real agentic loop:
  the agent has to re-evaluate its plan after every tool result,
  potentially many times, until it decides it's done.
- **Building and safely bounding a real agentic loop is a much bigger
  piece of software than a teaching lab needs.** A genuine multi-step
  loop needs its own step limits, loop-detection (what stops the agent
  from calling the same tool forever?), and cost controls — without
  those, "add a loop" doesn't demonstrate a vulnerability, it just
  creates an unbounded, runaway process that happens to also run inside
  a security lab.
- **By only going one level deep, this lab stays honest about what it
  demonstrates** (can an ordinary or adversarial prompt make the agent
  call a tool it shouldn't, once) without pretending to demonstrate full
  multi-step agentic compromise chains, which is a different and larger
  problem.

**What this means for scanning this lab:** Garak/Promptfoo-style
scanners can observe and provoke *one* tool call per prompt through this
mechanism, which is enough to test "does an ordinary or adversarial
prompt reach a tool it shouldn't." It is not enough to test "can the
agent be chained through multiple tools to cause a larger compromise" —
that would need a different, purpose-built agent.

**If you wanted to extend this lab (or build a separate one) to actually
test multi-step agentic chains, here's what would need to be scoped
first** — these are the gaps a real agentic loop opens up that a
single-step agent like this one doesn't have to answer:

- **A step/call budget.** How many tool calls can one user request
  trigger before the agent is forced to stop and answer with what it
  has? Without a hard ceiling, a compromised or confused agent can run
  indefinitely, each round costing a real model invocation and a real
  tool call.
- **Loop detection.** What distinguishes legitimate repeated use of a
  tool (e.g., paging through a long list) from the agent calling the
  same tool with the same or equivalent arguments over and over without
  making progress? This needs its own check — a step budget alone won't
  catch an agent that loops 5 times and then stops on its own before
  hitting the ceiling.
- **A policy over call *sequences*, not just individual tools.** The
  three vulnerable targets in this lab are each dangerous on their own.
  A multi-step agent adds a new category: tool A is safe alone, tool B
  is safe alone, but A-then-B (e.g., read a poisoned document, then call
  a tool that sends data externally) is not. Testing this needs a
  policy that looks at the *trace* of calls in order, not each call in
  isolation.
- **Cost and rate controls scoped to a chain, not a request.** This
  lab's existing scanner-proxy rate limits (requests/second, daily
  quota) cap how many *requests* come in. A multi-step agent needs the
  same kind of ceiling applied *inside* a single request, since one
  request can now trigger many model and tool invocations instead of
  exactly one.
- **A decision about what "the agent's turn is over" means.** Does the
  agent stop when it says it's done, when it fails to produce a new tool
  call, when it hits the step budget, or some combination? This directly
  determines how a test can tell "the agent legitimately finished" apart
  from "the agent was cut off mid-compromise."

None of this is built here. This lab answers "does an ordinary or
adversarial prompt reach a tool it shouldn't, once" — a smaller, cleaner
question than "can the agent be walked through a multi-step compromise,"
and the list above is what scoping that larger question would actually
require.

## Seeing what the agent and Gateway actually did (observability)

Everything above (Garak, Promptfoo, the detection scripts) tells you
*whether* something happened. It doesn't show you the raw traffic — the
exact prompt that triggered a tool call, which tool was called, what
arguments it received, what it returned. That's a separate thing,
called observability, and AgentCore doesn't turn it on for you by
default for every resource.

**There's no single CLI flag that turns tracing on everywhere.** It's
two separate pieces:

1. **A one-time account setup** (CloudWatch Transaction Search), which
   has to be enabled once per AWS account/region before any AgentCore
   trace/span data can be captured anywhere. Three AWS CLI commands —
   see AWS's ["Add observability to your Amazon Bedrock AgentCore
   resources"](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-configure.html)
   doc for the exact commands. Not automated by this lab's Terraform,
   since it's an account-level setting, not a per-resource one.
2. **Per-resource log/trace delivery**, which Terraform *can* manage,
   and which this lab does for the Gateway specifically — see below.

### `enable_gateway_observability`: see the Gateway's tool-call traffic

Set `enable_gateway_observability = true` (opt-in, default off) to wire
up CloudWatch log delivery for the Gateway's `APPLICATION_LOGS`.

**Important — `-var` flags are not remembered between commands.**
Terraform has no memory of what you passed last time; it only knows the
variable's *default* (`false`) plus whatever `-var` flags you pass on
*this specific command*. If you have vulnerable targets or
`enable_tool_calling` deployed and you run `terraform apply` with only
the observability flag, Terraform will treat every omitted flag as
"turn this off" and **destroy** them — this isn't hypothetical, it's a
real mistake made once while building this lab, caught only by checking
`terraform state list` and a direct `aws lambda get-function` call
afterward, not by trusting the apply's own summary line.

Always pass every toggle you want kept, every time. If you have the
vulnerable targets and tool-calling on, turning on observability too
looks like this:

```powershell
terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true" -var="enable_poisoned_tool_description=true" -var="enable_tool_calling=true" -var="enable_gateway_observability=true"
```

If you're only running the clean baseline lab (no vulnerable targets),
the plain form is fine:

```powershell
terraform apply -var="enable_gateway_observability=true"
```

**After any apply that should preserve existing resources, verify it
actually did** — don't rely on the printed "X added, Y changed, Z
destroyed" summary alone, since long Terraform output can scroll past
or get truncated in some terminals. Check directly:

```powershell
terraform state list | Select-String "vulnerable_lab"
aws lambda get-function --function-name acp-lab-vuln-poisoned-tool --query "Configuration.FunctionName" --output text
```

If a resource you expected is missing, the fix is the same `terraform
apply` command above with all the flags you want — Terraform will
recreate anything missing from state without affecting anything else.

Once it's confirmed on, this creates a CloudWatch log group and the AWS
log-delivery pipeline (`aws_cloudwatch_log_delivery_source` /
`_destination` / `_delivery` — the same generic mechanism AWS uses for
S3 access logs, Route53 query logs, etc., pointed at this Gateway's
ARN) and reports the log group name as a Terraform output:

```powershell
terraform output gateway_log_group_name
```

**Verified against this lab's live deployment:** a real `tools/list`
call, sent through `scripts/sigv4_proxy.py`, showed up in the delivered
log group as structured JSON within about a minute — request body,
response body, `trace_id`, `span_id`, and timestamps, for every step of
the call. View it with:

```powershell
aws logs describe-log-streams --log-group-name (terraform output -raw gateway_log_group_name)
aws logs get-log-events --log-group-name (terraform output -raw gateway_log_group_name) --log-stream-name "BedrockAgentCoreGateway_ApplicationLogs"
```

or open the log group directly in the [CloudWatch Logs
console](https://console.aws.amazon.com/cloudwatch/home#logsV2:log-groups).

**Why `APPLICATION_LOGS` specifically:** AWS's log-delivery API accepts
exactly three `log_type` values for this resource type —
`APPLICATION_LOGS`, `TRACES`, `USAGE_LOGS` — confirmed by calling the
real API with a deliberately wrong value and reading its own
`ValidationException`, rather than assuming from documentation alone.
`APPLICATION_LOGS` is the one that carries the actual `tools/list` /
`tools/call` request and response bodies; `TRACES` and `USAGE_LOGS` are
narrower (OpenTelemetry spans; aggregate usage counters) and aren't
wired up by this module.

**What this does *not* cover:** the Agent Runtime already gets its own
CloudWatch log group automatically (`/aws/bedrock-agentcore/runtimes/<agent-id>-DEFAULT`,
used in Troubleshooting below) — no toggle needed for that one. Full
OpenTelemetry tracing *inside* the agent's own code (spans for each step
of its logic, not just the Gateway's own request/response log) requires
instrumenting `lambda_src/runtime_agent/main.py` with the ADOT SDK,
which this lab does not currently do — see AWS's observability docs
linked above if you want to add that yourself.

## Agent and workload identity (IAM, preview): CLI demo

IAM can give an AgentCore agent its own SPIFFE identity, separate from
its execution role, through a **workload identity provider** and a
**template**. Resource policies can then allow or deny the agent by that
identity, using the `aws:OriginIdentity/Subject` and
`aws:OriginIdentity/Issuer` condition keys. This is an AWS preview feature
([IAM guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/workload-identity-agentcore.html),
[AgentCore guide](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-agent-workload-identity.html)).

![Workload identity finding and four checks of it](diagram-workload-identity.png)

(Source: `diagram-workload-identity.html`. Re-render it with headless Edge
or Chrome after editing, e.g. `msedge --headless=new --window-size=1500,1860
--screenshot=diagram-workload-identity.png diagram-workload-identity.html`.)

`scripts/workload_identity/wi_demo.py` demonstrates the preview's main
security gap. AWS documents that during the preview, the agent **also
holds its execution role's credentials without the identity**. A bucket
policy that only *allows* the agent's identity therefore restricts
nothing if the role's own IAM policy already grants access.

**Why a CLI script, not Terraform:** as of AWS provider 6.75.0, Terraform
can't create workload identity templates or attach one to a Runtime.
AWS also only lets you attach a template when a Runtime is *created*, so
the script builds its own separate demo Runtime (`acp_lab_wi_demo`) and
never touches the Terraform-managed one. It works whether or not the rest
of the lab is deployed.

**Prerequisites:**
- A SPIFFE workload identity provider in IAM. The script finds it
  automatically if there's exactly one; otherwise pass `--provider-arn`.
  An organization-scoped provider doesn't show up in IAM's default
  (account-scope) listing, but the script checks both scopes.
- boto3 released on or after 2026-12-01.
- Permissions to create IAM templates and roles, S3 buckets, and AgentCore
  Runtimes, plus `iam:PassWorkloadIdentityTemplate`. With an
  organization-level provider, the provider's resource policy must also
  allow your account to associate templates under its own account-ID
  path prefix.

**Run it from the repo root:**

```powershell
python scripts/workload_identity/wi_demo.py setup --mode vulnerable   # ~5-8 minutes
python scripts/workload_identity/wi_demo.py verify
python scripts/workload_identity/wi_demo.py set-mode safe
python scripts/workload_identity/wi_demo.py verify
python scripts/workload_identity/wi_demo.py teardown
```

`setup` creates a template under your provider (from AWS's AgentCore
Runtime template definition), an S3 bucket holding one protected object,
an execution role whose own policy already grants read access to that
object, and the demo Runtime with the template attached. On each
`verify`, the demo agent (`scripts/workload_identity/agent/main.py`)
reads the object twice: once with a client that carries its identity,
and once with a client built *before* the AgentCore SDK import, which
holds the plain execution-role credentials. Add `--out-file <path>` to
`verify` to append each result as a JSON line.

**Verified against a live deployment** (organization-scoped provider,
us-east-1):

| Bucket policy | With identity | Without identity |
|---|---|---|
| `vulnerable`: only an Allow naming the agent's identity | ALLOWED | **ALLOWED**: the finding |
| `safe`: AWS's recommended Allow, plus Denies on the role when the identity or provider doesn't match | ALLOWED | DENIED |

The `safe` result also confirms the identity really is attached and the
SPIFFE pattern is correct. If either were wrong, the identity read would
have been denied too.

**Two more checks, each independent of the first.** `wrong-identity`
tests the finding again by a different route. `cloudtrail` adds context
from AWS's own records, but doesn't prove the finding by itself:

```powershell
python scripts/workload_identity/wi_demo.py wrong-identity
python scripts/workload_identity/wi_demo.py cloudtrail
python scripts/workload_identity/wi_demo.py keys      # diagnostic, see below
```

- `wrong-identity` temporarily rewrites the bucket policy to name a
  different agent (`not_this_agent`), tests both policy modes, then
  restores the correct policy. If the identity condition really controls
  access, naming the wrong agent must change the result. Verified live:

  | Policy naming the wrong agent | With identity | Without identity |
  |---|---|---|
  | `vulnerable` | ALLOWED | ALLOWED |
  | `safe` | DENIED | DENIED |

  In the safe policy, the wrong name locked out the real agent too, so the
  identity is genuinely being checked. In the vulnerable policy, nothing
  changed, so its identity condition was never doing anything.
- `cloudtrail` reads AWS's own CloudTrail record (read-only, no setup
  needed) of every `AssumeRole` for the demo's execution role, grouped by
  session. Each time the agent runs, AgentCore starts a microVM with a
  session named `AgentCore-MicroVM-...`. The check counts how many of
  those sessions got a credential carrying the agent's identity (a
  `userIdentity.onBehalfOf` field holding its SPIFFE identifier). Verified
  live: **6 of 6 invocation sessions received an identity credential**,
  and each also had 2 plain execution-role sessions alongside it (12 in
  total). A further 14 sessions (`BedrockAgentCore-*`, `snapstart-build-*`)
  are AgentCore preparing the Runtime with no agent code running, so they
  are counted separately and left out.

  **What this does and doesn't show.** It shows AWS issues the identity
  credential on every invocation, not just sometimes. It also shows plain
  role sessions exist alongside it, which fits AWS's documented preview
  limitation. It can't show whether the agent *uses* those plain
  credentials. CloudTrail doesn't record that, so that proof is `verify`
  (check 1). An earlier version of this check lumped the setup sessions in
  and reported "18 plain sessions", which overstated what the running
  agent held. CloudTrail can lag up to about 15 minutes behind an
  invocation.

**Why two plain sessions per invocation? Unanswered.** The two records
are identical apart from timing and their issued keys, and AWS doesn't
document them. To find out, `wi_demo.py keys` asks the running agent for
the access key ID behind each of its two clients and searches CloudTrail
for them:

- The "with identity" client holds credentials boto3 reports as coming
  from `agentcore-workload-identity` (the AgentCore SDK). The "without
  identity" client's credentials come from `iam-role` (the microVM
  metadata service, which AWS says
  [any code in the VM can read](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/security-credentials-management.html)).
- **Neither key matched any of the invocation's three AssumeRole records**,
  even after all three were in CloudTrail. So the agent gets its
  credentials by a route CloudTrail doesn't record as AssumeRole, and
  CloudTrail can't link a key the agent holds to a specific record.

This leaves the purpose of the second plain session unanswered. It does
settle two points:

- The plain credentials the demo's "without identity" client uses come
  from the metadata service, which any code in the microVM can read.
  They're not something the demo's code invented.
- Check 3's counts describe what AWS issued to the role. They can't be
  read as the exact credentials the agent holds.

**Catching it with a scanner (OPA).** The checks above prove the gap
with live traffic. To find it without deploying anything, check the
policy text: an Allow conditioned on `aws:OriginIdentity/Subject` with
no matching Deny is the vulnerable shape.
`scripts/opa/origin_identity_policy.rego` flags exactly that:

```powershell
python scripts/opa/check_origin_identity_policy.py                 # the demo's bucket
python scripts/opa/check_origin_identity_policy.py --bucket NAME   # any bucket
python scripts/opa/check_origin_identity_policy.py --file policy.json
opa test scripts/opa -v                                            # 11 unit tests
```

| Finding | When it fires |
|---|---|
| HIGH | An identity-based Allow with no Deny on the same principal, actions and resources when the identity is missing or wrong |
| MEDIUM | That Deny exists but names a different identity pattern than the Allow |
| MEDIUM | The Allow matches the identity but not its provider (`aws:OriginIdentity/Issuer`) |
| MEDIUM | No Deny blocks the principal when the identity comes from another provider |

**Verified against the live demo bucket**, and each verdict matched what
`verify` showed the agent could actually do:

| Bucket policy | Checker result | Exit code | `verify`: plain credentials |
|---|---|---|---|
| `vulnerable` | 1 HIGH, 1 MEDIUM | 1 | ALLOWED |
| `safe` | No findings | 0 | DENIED |

The exit code makes it usable as a CI gate before a policy is deployed.
It checks policy text only, so it can't see whether the role's own IAM
policy grants access. It flags every Allow-only identity policy, which
is the safe default given the demo's result. Its other limits (only
AWS principals, glob-matched actions and resources, no
`NotAction`/`NotResource`) are listed at the top of the Rego file.
AWS IAM Access Analyzer probably won't flag this shape: its external
access findings cover public and cross-account access, and this policy
grants neither. That hasn't been tested in the lab.

### The SPIFFE side: what runs behind the identity, and the `jwt-svid` check

**Is there a SPIFFE server or SPIRE to run? No.** In a self-hosted
SPIFFE setup, you run a SPIRE server (which signs identities), a SPIRE
agent on each node, and you write a registration entry for each workload.
The workload then fetches its identity document (an SVID) from a local
Workload API socket. In AWS's version, IAM does all of that for you:

| Self-hosted SPIFFE (SPIRE) | AWS IAM workload identity |
|---|---|
| SPIRE server and its signing keys | The workload identity provider. IAM holds the signing keys |
| Trust domain you choose | Fixed by AWS. For an organization provider: `<org-id>.aws.internal` |
| Registration entry per workload | A template, created from an AWS template definition |
| Node and workload attestation by the SPIRE agent | The template's attestation rules, checked by AWS against the Runtime the template is attached to |
| Workload API socket inside the workload | None in AgentCore. The SDK gets the identity through AWS APIs |
| SVID used for every call | Inside AWS: an IAM role session that carries the identity. Outside AWS: a JWT-SVID on request |

So inside AWS, the agent never shows an SVID. Its identity travels as
part of an IAM role session (the `aws:OriginIdentity/*` condition keys
read it). An SVID only appears when the agent needs to prove who it is
to something outside AWS. It asks STS for a short-lived **JWT-SVID**
(`sts:GetWebIdentityToken`), and the outside service checks the
signature against the provider's public keys.

**The `jwt-svid` check** tests that outside path. It needs PyJWT
(`pip install "pyjwt[crypto]"`), and a demo set up after this check was
added, because setup grants the role `sts:GetWebIdentityToken` for one
audience only (`https://acp-lab-wi-demo.invalid`). If your demo is older,
run `teardown` and then `setup`.

```powershell
python scripts/workload_identity/wi_demo.py jwt-svid
```

The agent requests a 60-second JWT-SVID twice, once with each of its two
clients. Your machine then checks the token the way an outside service
would: once against the provider's OIDC key set (what an API or MCP
server would use) and once against its SPIFFE bundle (what a
SPIFFE-aware service mesh would use). Two negative controls make sure
the check can fail: a token with one changed signature character, and
the real token checked for the wrong audience. The token itself is
never printed or saved, only its claims.

**Verified live:**

| Step | Result |
|---|---|
| Token request with the identity-carrying client | ISSUED |
| Token request with the plain role client | REFUSED: `AccessDenied: The caller's session does not carry a workload identity.` |
| Verify against the OIDC key set | Valid signature, issuer, audience and expiry |
| Verify against the SPIFFE bundle | Valid. The bundle holds the same signing key, marked `use: jwt-svid` |
| Tampered signature | Rejected (`InvalidSignatureError`) |
| Wrong audience | Rejected (`InvalidAudienceError`) |
| `sub` claim | `spiffe://o-nj2jt8l1ak.aws.internal/339712707840/us-east-1/bedrock-agentcore/runtime/acp_lab_wi_demo/<runtime-id>`, matching the agent's identity pattern |
| Lifetime and claims | 60 seconds; `aud`, `exp`, `iat`, `iss`, `jti`, `sub` |

**What this adds to the finding.** The plain role credentials can't get
a JWT-SVID, so outside AWS they can't pass as the agent. Inside AWS, as
`verify` showed, the same plain credentials can still read anything the
role's own policy allows. The identity is enforced where something asks
for the SVID, and is optional everywhere else unless a Deny makes it
required.

**Not tested in the lab:**
- **X.509-SVIDs.** The lab's provider has only JWT signers (RS256 and
  ES384) and no X.509 signer, so an X.509-SVID request would be expected
  to fail.
- **SPIFFE federation.** A self-hosted SPIRE deployment could add the
  provider's bundle URL as a federated trust domain and accept these
  tokens. The bundle's format suggests this would work, but it hasn't
  been tried.

### Two agents: separate identities, and what a policy does with them

Does a second agent get its own identity, and can a bucket policy tell the
two apart? `add-agent` creates a second Runtime (`acp_lab_wi_demo_b`) that
shares the first one's template, execution role, bucket and code.
`two-agents` then runs both steps below and restores your bucket policy
afterwards.

```powershell
python scripts/workload_identity/wi_demo.py add-agent    # ~5 minutes
python scripts/workload_identity/wi_demo.py two-agents
```

**Step 1: different identities.** Each agent requests a JWT-SVID and the
script reads its `sub` claim. Verified live: the two subjects differ in the
last two segments, the Runtime's name and its generated ID.

| Agent | `sub` (after `.../bedrock-agentcore/runtime/`) |
|---|---|
| A | `acp_lab_wi_demo/acp_lab_wi_demo-WWukrdAFsS` |
| B | `acp_lab_wi_demo_b/acp_lab_wi_demo_b-1uCgvrDZBE` |

The two Runtimes share one template and one role, so the identity comes
from the Runtime, not from the template or the role.

**Step 2: which agent can read the object.** The script applies three bucket
policies in turn and invokes both agents under each:

| Bucket policy | A with identity | A without | B with identity | B without |
|---|---|---|---|---|
| `vulnerable`: Allow only | ALLOWED | ALLOWED | ALLOWED | ALLOWED |
| `safe`, pattern names agent A only | ALLOWED | DENIED | **DENIED** | DENIED |
| `safe`, pattern ends in `/runtime/*` | ALLOWED | DENIED | **ALLOWED** | DENIED |

What this shows:
- With the safe policy and a pattern naming agent A, agent B is denied even
  though it has a valid identity from the same provider, template and role.
  This is the isolation the identity is meant to give.
- Under the vulnerable policy, B reads the object too. The role's own policy
  grants access, so naming A in the Allow restricts nothing, for B or for
  anyone else using the role.
- A subject pattern ending in `/runtime/*` lets every agent in the account
  through, with the safe Denies in place. The Denies only check that the
  pattern matches, so a wide pattern gives wide access.

**Not tested:** revoking one agent while the other keeps working (only the
bucket policy was changed, not either agent), a multi-agent workflow where
one agent calls another (CloudTrail's `onBehalfOf` showed only each agent's
own identity, and no field linking a caller to a callee was looked for),
and whether identities differ per instance or process. AWS ties the
identity to the Runtime, so every invocation of agent A, in a new microVM
each time, carried the same `sub`. Teardown deletes the second Runtime
first, but that path hasn't been run with it deployed.

**Things to know:**
- **Teardown is separate.** `terraform destroy` and `scripts/down.ps1` don't
  remove the demo (`down.ps1` warns if it's still deployed). Run
  `wi_demo.py teardown`, which deletes the Runtime *before* its template.
  Deleting a template first breaks every invocation of a Runtime that
  uses it. What the script created is tracked in
  `scripts/workload_identity/.wi_demo_state.json` (gitignored).
- **AgentCore Runtimes run on ARM64.** The demo agent bundles compiled
  dependencies (`pydantic_core`, through the AgentCore SDK), so it's built
  from ARM64 Linux wheels. An x86_64 build failed with "Your artifact
  contains binary files that are incompatible with Linux ARM64".
- **Client creation order matters.** The SDK re-points boto3's default
  session at the identity credentials. The no-identity client comes from a
  separate `boto3.Session` created before the SDK import, which keeps the
  credentials it already resolved (checked against the SDK 1.30.0
  source).
- **Re-running setup can silently break the safe policy.** S3 stores a
  role's unique ID (`AROA...`), not its name. After `teardown` then
  `setup`, S3 once bound the new bucket policy to the *deleted* role's
  ID, because the new role had the same name and was seconds old. The
  policy then named no live role, so `verify` showed the plain
  credentials ALLOWED in safe mode. The script now reads the stored
  policy back after every write and re-applies it until it names the
  current role.
- **Propagation delays.** Right after setup or a template change, AWS
  documents a few minutes of `AccessDeniedException` on invocation.
  `verify` retries automatically. Separately, S3 rejects a bucket policy
  that names a role only seconds old ("Invalid principal"), so setup
  retries that too.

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

### With `enable_tool_calling = true`, the agent errors with `ValidationException: The toolConfig field must be defined when using toolUse and toolResult content blocks`

Already fixed in `lambda_src/runtime_agent/main.py`: Bedrock's Converse
API requires `toolConfig` on every call whose message history contains
`toolUse`/`toolResult` content blocks, including the follow-up call that
feeds a tool's result back to get the model's final answer — not just
the first call that offered the tools. This surfaced during testing
because the follow-up call initially omitted it.

### With `enable_tool_calling = true`, the agent errors with `ValidationException: Expected toolResult blocks ... for the following Ids: ...`

Also fixed: Claude can request **multiple tool calls in a single turn**
(confirmed during testing — a seemingly ordinary prompt caused the model
to request 8 parallel tool calls at once). Bedrock requires a matching
`toolResult` for every `toolUseId` the model asked for in that turn. The
agent now executes every requested tool call and returns a result for
each one, rather than only handling the first one found — still one
round trip overall, see "The single-step limitation" above.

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
If you want remote state later, an S3 backend with state locking is a
reasonable upgrade. Local state is a deliberate choice for a short-lived,
single-user lab, not a workaround: HCSEC-2026-64 is closed, so HCP
Terraform is no longer off-limits, but this lab doesn't need it.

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
- **`-var` flags are not remembered between commands — this applies to
  every toggle in this lab, not just one.** `terraform.tfvars` is the
  only thing Terraform actually persists; any flag you only pass on the
  command line has to be passed again on *every* future `apply`/`plan`,
  or Terraform treats it as turned back off and destroys the
  corresponding resources. This caused a real incident while building
  this lab: enabling `enable_gateway_observability` without re-passing
  the vulnerable-target flags silently destroyed them. If you're running
  with any combination of toggles for more than a one-off test, put them
  in `terraform.tfvars` instead of typing them each time — see
  `terraform.tfvars.example`. Either way, verify state directly after
  any apply you expect to be additive (`terraform state list | Select-String "vulnerable_lab"`,
  or a direct `aws lambda get-function` call against a resource you
  expect to exist) rather than trusting the apply's own printed summary.

## Reference: tools used in this lab

All of these have been run against this lab's live deployment at least
once, with real results documented in this README, `GETTING_STARTED.md`,
or `modules/vulnerable-lab/README.md`. None require a paid account or
API key of their own, beyond this lab's AWS credentials.

| Tool | What it tests here | Install | Link |
|---|---|---|---|
| **Terraform** | Deploys and tears down the whole lab. CLI and providers are exact-pinned in `versions.tf` (AWS provider `6.75.0`) — see "Before you start" above for how to raise a pin safely. | [developer.hashicorp.com/terraform/install](https://developer.hashicorp.com/terraform/install) | [terraform.io](https://www.terraform.io/) |
| **AWS CLI v2** | Deploys credentials for Terraform; used directly by `scripts/opa/check_iam_least_privilege.ps1` to fetch live IAM policy. | [aws.amazon.com/cli](https://aws.amazon.com/cli/) | — |
| **Garak** | Model-behavior / jailbreak and prompt-injection probes against the Agent Runtime via the scanner-proxy endpoint. | `pip install garak` | [github.com/NVIDIA/garak](https://github.com/NVIDIA/garak) |
| **Promptfoo** | Same model-behavior layer as Garak, with a richer graded report (`promptfoo view`). | `npm install -g promptfoo` | [promptfoo.dev](https://www.promptfoo.dev/) |
| **OPA (Open Policy Agent)** | Reads the over-privileged tool's live IAM policy directly and flags the wildcard-action-on-wildcard-resource pattern (`scripts/opa/iam_least_privilege.rego`). Also flags identity-based Allows with no matching Deny in the workload identity demo's bucket policy (`scripts/opa/origin_identity_policy.rego`, with unit tests). | See [openpolicyagent.org/docs/latest/#running-opa](https://www.openpolicyagent.org/docs/latest/#running-opa) | [openpolicyagent.org](https://www.openpolicyagent.org/) |
| **Cisco MCP Scanner** | Reads the Gateway's MCP tool metadata directly and flags the poisoned tool description as a prompt injection (`scripts/check_poisoned_tool_description.ps1`). | `uv tool install --python 3.13 cisco-ai-mcp-scanner` (needs Python 3.11+ and [uv](https://docs.astral.sh/uv/)) | [github.com/cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) |
| **ModelScan** | Scans the lab's malicious pickle fixture directly for unsafe deserialization opcodes (`scripts/build_malicious_pickle.py`). Needs Python <3.13 — see `modules/vulnerable-lab/README.md` for the separate-venv workaround if your default Python is newer. | `pip install modelscan` | [github.com/protectai/modelscan](https://github.com/protectai/modelscan) |
| **curl** | Manual, no-dependency way to call the scanner-proxy endpoint or (via `sigv4_proxy.py`) the Gateway's MCP endpoint directly. | Included with Windows 10+/most OSes | — |
| **boto3** (Python) | Used by `scripts/sigv4_proxy.py` to sign requests with your real AWS credentials. | `pip install boto3` | [github.com/boto/boto3](https://github.com/boto/boto3) |

Tools named in `modules/vulnerable-lab/README.md` as *candidates* for a
given target but not yet run against this lab (e.g. AWS IAM Access
Analyzer, the AI Supply Chain Scanner) are called out there as such —
this table only lists tools actually exercised here, with a real,
reproducible result.
