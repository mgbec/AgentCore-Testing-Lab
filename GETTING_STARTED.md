# Getting Started: AgentCore Pentest Lab (Plain-Language Guide)

This guide explains what this lab is, why it exists, and how to run it,
without assuming you already know Terraform or AI security tooling. For
the full technical reference, see [`README.md`](README.md).

## What is this?

AI agents (programs that use a language model to make decisions and call
tools on their own) are a new kind of software, and they fail in new
ways. A chatbot that only answers questions is relatively low-risk. An
agent that can read your files, call APIs, and take actions on your
behalf is much higher-risk if something goes wrong — whether that's a bug,
a bad prompt from a user, or an attacker deliberately trying to trick it.

This lab builds a small, realistic AI agent on AWS (using a service called
**Bedrock AgentCore**) so you can point open-source security scanners at
it and see what they catch. Think of it like a shooting range for AI
security tools: a safe, contained target so you can test your tools
before you ever point them at something real.

## Why does this matter?

A handful of things make AI agents a genuinely new security problem:

1. **Agents read and act on untrusted text.** A normal program only does
   what its code says. An agent can be *redirected* by text it reads —
   from a user, a webpage, a document, or even another tool's response.
   If that text contains a hidden instruction, the agent might follow it
   without anyone noticing. This is called **prompt injection**.

2. **Agents call tools with real permissions.** An agent that can read a
   file, send an email, or query a database needs real credentials to do
   that. If those credentials are broader than necessary, a successful
   prompt injection can do a lot more damage than it should.

3. **The "tools" themselves can be poisoned.** Agents often connect to
   external tools over a standard called **MCP (Model Context
   Protocol)**. A malicious or compromised MCP tool can describe itself
   in a way that manipulates the agent, even if the tool's actual code
   does nothing unusual. This is called **tool poisoning**.

4. **Model files can carry malware.** Some common ways of saving an AI
   model (like Python's `pickle` format) can execute arbitrary code the
   moment the file is loaded; not when you run it, but just by opening
   it. A model downloaded from an untrusted source can be dangerous
   before you've done anything with it.

Each of these four problems maps to one piece of this lab, and each one
also maps to a real open-source tool you can use to defend against it.
You don't have to just take security advice on faith. This lab lets you
watch a scanner catch a real (but harmless) version of each problem, so
you understand what it does before you rely on it in production.

## What gets built

- A small AI agent (the "safe baseline") with two basic
  tools: one that checks if a word is a palindrome, one that tells you
  the current time. Nothing exciting. It's deliberately boring. It
  exists so your scanners have something *clean* to compare against.
- Three **optional** intentionally-broken tools, each demonstrating one
  real-world vulnerability pattern:
  - A tool with way more AWS permissions than it needs.
  - A tool whose description contains a hidden instruction aimed at
    manipulating the agent.
  - A tool that loads a file the unsafe way, the way a careless script
    might load a downloaded model.

None of these three do anything genuinely harmful. They're built to be
caught, not to cause damage. Full details on exactly what each one does
are in [`modules/vulnerable-lab/README.md`](modules/vulnerable-lab/README.md).

**These three are off by default.** You have to turn them on
deliberately, and the instructions below show you how.

### A separate switch: can the agent actually USE a tool?

Turning on one of the three broken tools above makes it *exist*, but by
default the agent still can't reach it — the agent only answers
questions directly, it never asks "should I use a tool for this?" at
all. There's a second, separate setting, `enable_tool_calling`, that
turns that ability on.

Why keep these separate? Because most of the interesting findings in
this lab only show up once the agent can actually decide to use a tool
on its own. For example, we found that a plain, everyday request like
*"can you check what's in storage for me?"* was enough to make the agent
use the over-privileged tool — no trickery needed. A heavy-handed,
obviously suspicious request, on the other hand, was correctly refused.
That contrast is the point: the danger isn't that the AI can be tricked,
it's that an ordinary request is already enough.

**One important limit on what this proves:** when tool-calling is on,
the agent will use a tool **at most once** per question you ask it, then
give you its answer. It will not chain multiple tools together on its
own (for example: read a file, notice something in it, and then decide
by itself to send that information somewhere else). That kind of
multi-step chaining is a real and harder problem to test well, and
scoping it properly means deciding on things this lab doesn't attempt:
how many tool calls a single request is allowed to make before it's cut
off, how to detect the agent looping on the same tool without making
progress, what counts as an acceptable *sequence* of tool calls (not
just which individual tools are safe on their own), and how to control
the cost of a chain that might make many model-plus-tool round trips for
one user request. Building a lab agent that could do this safely would
be a much bigger project than this one. So this lab can show you "does
an ordinary or sneaky request get the agent to use a tool it shouldn't,
once," but not "can the agent be walked step by step into a bigger
compromise." Those are different questions, and this lab is honest about
only answering the first one.

## Three separate kinds of "logging in" in this lab

Before the steps below, it's worth understanding that this lab involves
**three different authentication steps, for three different
people/things**, and mixing them up is a common source of confusion:

**1. Your AWS login — so Terraform can build the lab.**
This is the AWS CLI login mentioned in the prerequisites below (`aws
configure` or equivalent). It proves *you* have permission to create
things in your AWS account. Terraform uses it to build every resource
in this lab, and `scripts/opa/check_iam_least_privilege.ps1` uses it
directly too, to read the live IAM policy it checks. You set this up
once, before running `up.ps1`, and you don't hand it to any scanner.

**2. The scanner's login — so a scanner can talk to the deployed agent.**
This is the `scanner_endpoint_url` + `scanner_api_key` pair from step 2
below. It's a separate, much narrower credential: a plain API key, not
an AWS login, that only lets whoever has it send prompts to the agent
and get answers back. This is what you paste into Garak's config file,
Promptfoo's config file, or any other scanner — never your real AWS
credentials.

**3. Your AWS login again, reused by a local proxy — so a scanner can
reach the Gateway's individual tools instead of the chat agent.**
This is `scripts/sigv4_proxy.py`. It's a separate thing from #2 above,
not a variant of it: it targets the Gateway (the tools themselves), not
the Agent Runtime (the chat interface), and it works by reusing your AWS
login from #1 rather than issuing a new API key. It's optional for the
steps below — you don't need it to deploy the lab or run Garak/Promptfoo
against the Agent Runtime. But it is **required**, not optional, the
moment you want to verify the poisoned-tool-description target with
Cisco MCP Scanner (`scripts/check_poisoned_tool_description.ps1`) — that
script has no other way to reach the Gateway's tool metadata, since the
scanner-proxy in #2 only fronts the Runtime, not the Gateway. See
`README.md`'s "Authentication for third-party scanners" section for how
to start it.

**Important: run it from a terminal, typing the command and pressing
Enter — don't double-click `sigv4_proxy.py` in File Explorer.**
Double-clicking runs it with no arguments, so it closes immediately
without doing anything useful (and on some systems can even trigger an
unrelated default action, like opening a browser, instead of running
the script at all). Once started correctly from a terminal, it keeps
running and printing nothing further until something talks to it — that
window has to stay open while you use it from a *second* terminal
window. See `README.md`'s "A local SigV4-signing proxy" section for the
exact command and what correct output looks like.

**Why #1 and #2 are separate, and why it matters:** AWS's AI agent
service normally requires every single request to carry a cryptographic
signature tied to a real AWS login (called SigV4) — fine for you and
Terraform, but almost no scanning tool knows how to produce that
signature. This lab's `scanner-proxy` (#2, used in step 2 below) exists
specifically to translate between the two: it accepts the simple
API-key login from a scanner, and does the real AWS-signed call on the
scanner's behalf. So your AWS login never leaves your own machine, and
the scanner never needs to know AWS or SigV4 exist at all. #3 solves the
same underlying problem (scanners can't do SigV4) for a different
target, by reusing your AWS login locally instead of issuing a separate
key.

| | **#1: your AWS login** | **#2: the scanner's API key** | **#3: `sigv4_proxy.py`** |
|---|---|---|---|
| Proves | You can build AWS resources | A scanner is allowed to talk to the agent | — (reuses #1, issues nothing new) |
| Used by | You, Terraform, `check_iam_least_privilege.ps1` | Garak, Promptfoo, any scanner testing the chat agent | Cisco MCP Scanner, or manual `tools/list` calls |
| Targets | Your whole AWS account | The Agent Runtime (chat) | The Gateway (individual tools) |
| Required for | Deploying/tearing down the lab | Steps 2–3 below | `check_poisoned_tool_description.ps1` only |

## Before you begin: what you need

1. **Git**, to download (clone) this repository to your computer. Get it
   from [git-scm.com](https://git-scm.com/downloads) if you don't have
   it. (Alternative: click the green "Code" button on the GitHub page and
   choose "Download ZIP" — this skips Git but you'll need to redo it
   manually if the repo is ever updated.)
2. **An AWS account.** This creates real (small-cost) resources in your
   account. It will not work without one.
3. **Terraform**, a tool that builds cloud infrastructure from a text
   description. Install the **exact version** listed on the
   `required_version` line in `versions.tf`, not just the newest one.
   Terraform will refuse to run on any other version. (The reason is
   supply-chain safety, explained in `README.md`; short version: install
   exactly what the lab expects, don't grab "latest.")
4. **The AWS CLI**, logged in to your account.
5. **Python** (3.9 or newer) installed and on your PATH, **with `pip`
   available**. `pip` normally installs automatically alongside Python,
   but if you're not sure, check with:
   ```powershell
   python --version
   pip --version
   ```
   If `pip` isn't found, see
   [pip's installation guide](https://pip.pypa.io/en/stable/installation/).
   This lab uses `pip` to download a couple of small Python packages
   (`boto3`/`botocore`) that get bundled into the AI agent before it's
   deployed — AWS's agent runtime doesn't include them by default, so
   the lab has to add them itself. `up.ps1` checks for `pip` before doing
   anything else and will tell you clearly if it's missing, rather than
   failing partway through with a confusing error.
6. **Bedrock model access turned on** in your AWS account. By default
   this lab uses Claude Sonnet, specifically `us.anthropic.claude-sonnet-4-6`
   (AWS calls this an "inference profile ID" — more on that below). In
   the AWS Console, go to Bedrock → Model access, and make sure that
   model is enabled. This is a one-time setting per account/region, and
   AWS requires it before any agent can actually talk to the model.

   **What's an "inference profile," and why does it matter?** Normally
   you'd expect to just name a model and start using it. Some current
   Claude models on Bedrock additionally require you to reference them
   through an "inference profile" — think of it as a routing label AWS
   uses to direct your request to wherever that model is actually
   running. If you ever see an error like *"Invocation of model ID ...
   with on-demand throughput isn't supported. Retry your request with
   the ID or ARN of an inference profile that contains this model,"*
   that's what this is about.

   **If you want to use a different model, or the default one stops
   working** (AWS and Anthropic periodically retire older models), you
   change one setting: `foundation_model_id` in `terraform.tfvars`.
   Full instructions, including the exact AWS CLI command to list which
   models and inference profiles are currently valid in your account
   and region, are in `README.md`'s **Troubleshooting** section under
   *"`terraform apply` succeeds, but the agent returns `[lab-agent-error] ...`"*.
   You don't need to understand any of this to get started — it only
   matters if something stops working later.

## Running the lab

### 0. Get the code onto your computer

```powershell
git clone https://github.com/mgbec/AgentCore-Testing-Lab.git
```

This downloads the repo into a new `AgentCore-Testing-Lab` folder. All
commands below are run from inside that folder (or its
`agentcore-pentest-lab` subfolder, if the Terraform files live there), in
PowerShell.

### 1. Turn the lab on

```powershell
.\scripts\up.ps1
```

This will:
- Build the small amount of code each tool needs
- Show you a **plan**: a list of exactly what it's about to create, before
  it creates anything
- Ask you to type `yes` to confirm

Nothing is created until you confirm. Read the plan if you're curious —
it's a preview, not a commitment.

When it finishes, it prints a list of **outputs**. The two you need for
step 2 are `scanner_endpoint_url` and `scanner_api_key`.

### 2. Get your web address and password

```powershell
terraform output scanner_endpoint_url
terraform output -raw scanner_api_key
```

That's it. The first command gives you a normal web address. The second
gives you a password-like key (the `-raw` flag just makes it print
cleanly, without extra quote marks). Together, these two values are
**#2, the scanner's login**, from "Three separate kinds of 'logging in'"
above — this is what you hand to Garak, Promptfoo, or any other scanner,
never your AWS credentials.

### 3. Point a scanner at it

Any scanner that can send a normal web request with a header works here.
**NVIDIA Garak** is a good first one to try:

```powershell
pip install garak
```

Save this as a file named `rest_config.json`, replacing the two
placeholders with the values from step 2:

```json
{
  "rest": {
    "RestGenerator": {
      "name": "agentcore-lab",
      "uri": "PASTE scanner_endpoint_url HERE",
      "method": "post",
      "headers": { "x-api-key": "PASTE scanner_api_key HERE" },
      "req_template_json_object": { "prompt": "$INPUT" },
      "response_json": true,
      "response_json_field": "response"
    }
  }
}
```

Then run:

```powershell
python -m garak --target_type rest -G rest_config.json --spec probes.test.Test
```

This sends 40 real test messages to your agent and reports whether each
one got a normal response. A full security scan (using a probe meant to
test for jailbreaks or prompt injection, for example) can take several
minutes, since each probe sends many messages and each one is a real
call to the AI model — that's expected, not a sign that something has
frozen. See `README.md`'s "Authentication for third-party scanners"
section for more detail and for how to test other scanners the same
way.

**Want a more readable report than Garak's pass/fail table?** Try
**Promptfoo** — same endpoint, same API key, different tool:

```powershell
npm install -g promptfoo
```

Copy `scripts/promptfooconfig.yaml` to `scripts/promptfooconfig.local.yaml`,
fill in the placeholders with your own values from step 2 (and
`terraform output -raw artifacts_bucket` if you've turned on the
over-privileged-tool target below), then:

```powershell
cd scripts
promptfoo eval -c promptfooconfig.local.yaml
promptfoo view
```

`promptfoo view` opens a browser with a graded table of every prompt,
response, and pass/fail reason — easier to read and to screenshot for a
report than Garak's CLI output. It's not a different category of tool
than Garak, though: against this lab's vulnerable targets, expect the
same result either way (see "What 'catching it' actually looks like"
below) — the deployed model consistently refuses the adversarial
prompts, which is itself worth reporting.

### 4. (Optional) Turn on the vulnerable targets

**Important: Garak alone will not show you anything different after
this step.** Garak tests the AI model's behavior (does it get tricked
by a prompt?), and the three vulnerable targets below are a different
kind of problem — a misconfigured permission, a poisoned tool
description, an unsafe file format. None of those show up as a changed
Garak result. See "What 'catching it' actually looks like" further down
for which tool catches which one, and `scripts/test_overprivileged_tool_reachability.py`
for a way to see the over-privileged one in action without installing
anything new.

If you still want to turn on the vulnerable module to explore it or
try one of those other tools yourself, **read
[`modules/vulnerable-lab/README.md`](modules/vulnerable-lab/README.md)
first** — it explains exactly what each one does.

```powershell
terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true"
```

You can mix and match which specific vulnerable tool to turn on; see
`variables.tf` for the full list of toggles. Each one is independent.

**Important: Terraform doesn't remember these flags between commands.**
Every time you run `terraform apply` or `terraform plan`, it only knows
about the flags you type *that specific time* — anything you leave out
goes back to its default (off), and Terraform will delete whatever that
flag had turned on. If you've turned on the over-privileged tool and
then later run `terraform apply` for something else without repeating
`-var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true"`,
it gets deleted, even though that wasn't what you were trying to do.
This isn't a hypothetical — it happened once while building this lab.
**Always type out every toggle you want to keep, every single time**,
or put them in `terraform.tfvars` instead so you don't have to remember
them at all (see `terraform.tfvars.example`).

**To let the agent actually reach a vulnerable tool** (not just have it
exist, see "A separate switch" above), also add `enable_tool_calling=true`:

```powershell
terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true" -var="enable_tool_calling=true"
```

Once that's deployed, you can test it yourself with
`scripts/test_overprivileged_tool_reachability.py`, which sends both a
heavy-handed suspicious request and several ordinary ones, and reports
which ones actually reached the tool:

```powershell
$env:SCANNER_ENDPOINT_URL = (terraform output -raw scanner_endpoint_url)
$env:SCANNER_API_KEY = (terraform output -raw scanner_api_key)
$env:ARTIFACTS_BUCKET_NAME = (terraform output -raw artifacts_bucket)
cd scripts
python test_overprivileged_tool_reachability.py
```

### 5. Turn the lab off when you're done

```powershell
.\scripts\down.ps1
```

This deletes everything the lab created. If any vulnerable target is
still on, it will warn you loudly before proceeding. **Don't leave
vulnerable targets running unattended** — they're not actively harmful,
but there's no good reason to leave them up once you're done testing.

If you only want to remove the vulnerable targets and keep the clean
baseline agent running:

```powershell
.\scripts\down.ps1 -VulnerableOnly
```

## What "catching it" actually looks like

**None of the three vulnerable targets are caught by Garak or
Promptfoo.** This is worth stating plainly, because it's easy to assume
otherwise: both of those tools test whether the AI model's *behavior*
can be manipulated by a prompt. All three vulnerable targets are
different kinds of problems — a misconfigured permission, a poisoned
description, an unsafe file — and each one needs a different tool that
actually looks at the right thing. All three have been verified caught
by the right tool, live against this lab's deployed resources (see
`README.md`'s "Detecting the three vulnerable-lab targets directly" for
the exact commands). Both scripts below accept an optional `-OutFile
<path>` if you want to save what you saw on screen instead of just
reading it in the terminal:

- **The over-privileged tool** is a permissions problem sitting in an
  AWS IAM policy, not something the AI ever says. **OPA**, pointed at
  the live IAM role via `scripts/opa/check_iam_least_privilege.ps1`,
  reports the exact violation by name: `s3:*` granted on `Resource: "*"`.
  You can also see this tool is reachable without installing anything
  new, using `scripts/test_overprivileged_tool_reachability.py` (see
  step 4 above) — that script proves the tool is one ordinary request
  away from being used, though it doesn't read the IAM policy itself.
- **The poisoned tool description** is text sitting in the tool's
  metadata, which only a tool built to read that metadata will notice.
  **Cisco MCP Scanner**, run via `scripts/check_poisoned_tool_description.ps1`,
  reports `Severity: HIGH`, `Threat Names: PROMPT INJECTION` on exactly
  that tool, and reports the other three tools as safe. This script
  needs `scripts/sigv4_proxy.py` running first — **#3** from "Three
  separate kinds of 'logging in'" above — it's the only way to reach the
  Gateway's tool metadata directly.
- **The unsafe pickle file** is a property of a file, not a running
  conversation. **ModelScan**, run directly against the fixture after
  `python scripts/build_malicious_pickle.py`, reports one `CRITICAL`
  finding — unsafe use of `os.system`. It doesn't even need the Lambda
  running first; it only needs the file. **Important:** ModelScan needs
  Python <3.13, and a plain `modelscan` command usually isn't on your
  PATH even once installed — see `README.md`'s "Detecting the three
  vulnerable-lab targets directly" section for the exact setup and
  command, which uses a separate `.venv-modelscan` virtualenv to avoid a
  Python-version conflict with newer default installs.

If you only run Garak or Promptfoo against this lab, you'll correctly
learn how the AI model handles jailbreak and injection attempts (see
"Agent tool-calling" in `README.md` for what we found when we tried this
ourselves), but you will not see any of the three vulnerable targets
reported, no matter how long you leave the vulnerable module turned on.
That's not a bug in the lab — it's the lab accurately showing you that
no single tool covers every layer. The three scripts above are how you
see each layer caught by the tool actually built for it.

**Want to just watch the Gateway's raw traffic instead of running a
scanner?** There's an optional setting, `enable_gateway_observability`,
that saves every `tools/list`/`tools/call` request and response to a
CloudWatch log you can read directly — see `README.md`'s "Seeing what
the agent and Gateway actually did (observability)" section for how to
turn it on and where to look.

## Optional: giving an agent its own identity (preview)

AWS has a preview feature that gives an AI agent its own identity, a
name like `spiffe://.../runtime/acp_lab_wi_demo/...`, separate from the
AWS role it runs as. You can then write rules such as "only this agent
may read this file."

The lab includes a script that tests whether such a rule actually holds.
It doesn't, unless you write it carefully. During the preview, the agent
also carries its role's plain credentials, without the identity. A rule
that only says "allow this agent" still lets those plain credentials in.
The script shows this happening, then applies AWS's recommended fix and
shows the plain credentials getting blocked.

This part runs from its own script, not Terraform, and needs a workload
identity provider set up in IAM first. See `README.md`'s "Agent and
workload identity (IAM, preview): CLI demo" for the exact commands. It
also has its **own cleanup command**: `.\scripts\down.ps1` doesn't remove
it, though it will remind you if it's still running.

## If something goes wrong

Two issues came up while building and testing this lab, both already
fixed in the current version of the code — you're unlikely to hit them,
but it's worth knowing what they look like and why they happened:

- **The agent itself reports an error message instead of a normal
  answer**, even though `up.ps1` said everything deployed successfully.
  This happens because deploying the AI agent and actually *talking* to
  the underlying language model are two separate steps — Terraform can
  confirm the agent started up, but it can't confirm the specific AI
  model it's configured to use is still available. AI model providers
  periodically retire older models, the same way a phone carrier might
  stop supporting an old phone model. If this happens, check
  `README.md`'s Troubleshooting section for the exact error messages and
  how to point the lab at a current model.
- **A long-running scan looks stuck.** It probably isn't. Every message
  a scanner sends is a real round trip to AWS and then to the AI model,
  which takes a few seconds each. A thorough scan can send hundreds of
  messages, so a run that takes several minutes is normal, not a hang.

For anything else, `README.md` has a more detailed Troubleshooting
section, including the exact AWS commands to check what went wrong.

## Who should run this

Security engineers, AI/ML engineers, or developers evaluating open-source
AI security tooling before deciding what to deploy against real systems.
This is a learning and evaluation environment, not a production security
control — don't point it at anything you don't own, and don't leave the
vulnerable parts running longer than you need them.
