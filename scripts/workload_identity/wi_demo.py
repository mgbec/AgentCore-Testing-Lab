"""
IAM agent and workload identity (preview) demo for the AgentCore pentest lab.

Builds a small, separate AgentCore Runtime whose execution role carries a
SPIFFE workload identity, then shows whether an S3 bucket policy that names
that identity actually restricts access to the agent.

WHY A CLI SCRIPT AND NOT TERRAFORM
As of AWS provider 6.75.0 (the newest release when this was written),
Terraform can't create IAM workload identity templates or attach one to an
AgentCore Runtime. AWS also only allows attaching a template when a Runtime
is CREATED -- an existing Runtime can't gain one -- so this script creates
its own demo Runtime and never touches the Terraform-managed one.

WHAT IT CREATES (all tagged Project=agentcore-pentest-lab, WorkloadIdentityDemo=true)
  - An IAM workload identity template under your provider (from AWS's
    AgentCore Runtime template definition).
  - An S3 bucket with one protected object (protected/secret.txt) and the
    agent's code zip (code/).
  - An IAM execution role for the demo agent. Its own policy ALREADY grants
    s3:GetObject on the protected object -- the common real-world case the
    identity condition is supposed to narrow.
  - An AgentCore Runtime (acp_lab_wi_demo) with the template attached.

THE TWO BUCKET-POLICY MODES
  vulnerable  Only an Allow that names the agent's identity. Looks locked to
              the agent, but the role's own IAM policy still grants access,
              so calls made WITHOUT the identity also succeed.
  safe        AWS's recommended policy: the same Allow, plus Denies on the
              role when the identity (or its provider) doesn't match.

USAGE (from the repo root)
  python scripts/workload_identity/wi_demo.py setup --mode vulnerable
  python scripts/workload_identity/wi_demo.py verify
  python scripts/workload_identity/wi_demo.py set-mode safe
  python scripts/workload_identity/wi_demo.py verify
  python scripts/workload_identity/wi_demo.py wrong-identity   # independent check 2
  python scripts/workload_identity/wi_demo.py cloudtrail       # independent check 3
  python scripts/workload_identity/wi_demo.py keys             # diagnostic: where each credential comes from
  python scripts/workload_identity/wi_demo.py jwt-svid         # SPIFFE side: get and verify a JWT-SVID
  python scripts/workload_identity/wi_demo.py add-agent        # create a second agent (shares template and role)
  python scripts/workload_identity/wi_demo.py two-agents       # do the two agents get different identities?
  python scripts/workload_identity/wi_demo.py teardown

State (names/ARNs of what was created) is kept in
scripts/workload_identity/.wi_demo_state.json (gitignored) so teardown knows
what to delete. Requires boto3 released on or after 2026-12-01. The jwt-svid
check also needs PyJWT with crypto support: pip install "pyjwt[crypto]".
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
STATE_FILE = HERE / ".wi_demo_state.json"
AGENT_SRC = HERE / "agent"
BUILD_DIR = REPO_ROOT / ".build" / "wi_demo_agent"

RUNTIME_NAME = "acp_lab_wi_demo"  # runtime names can't contain hyphens
SECOND_RUNTIME_NAME = "acp_lab_wi_demo_b"  # used by add-agent / two-agents
ROLE_NAME = "acp-lab-wi-demo-runtime"
TEMPLATE_NAME = "acp-lab-wi-demo"
PROTECTED_KEY = "protected/secret.txt"
# Audience for the jwt-svid check. ".invalid" is reserved and never resolves, so a
# token issued for it can't be replayed to any real service.
JWT_AUDIENCE = "https://acp-lab-wi-demo.invalid"
DEFINITION_PREFIX = "arn:aws:iam::aws:workload-identity-template-definition/bedrock-agentcore.amazonaws.com/"
TAGS = {"Project": "agentcore-pentest-lab", "WorkloadIdentityDemo": "true", "Ephemeral": "true"}


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------

def log(msg):
    print(f"[wi-demo] {msg}", flush=True)


def load_state():
    return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2))


def clients(region):
    return {
        "iam": boto3.client("iam", region_name=region),
        "s3": boto3.client("s3", region_name=region),
        "ctl": boto3.client("bedrock-agentcore-control", region_name=region),
        "data": boto3.client("bedrock-agentcore", region_name=region),
        "sts": boto3.client("sts", region_name=region),
    }


def find_provider(iam, provider_arn):
    """Return the provider dict. Auto-picks when exactly one SPIFFE provider is visible."""
    if provider_arn:
        return iam.get_workload_identity_provider(WorkloadIdentityProviderArn=provider_arn)
    found = []
    for scope in ("ORGANIZATION", "ACCOUNT"):
        found += iam.list_workload_identity_providers(ResourceScope=scope).get("WorkloadIdentityProviders", [])
    found = [p for p in found if p.get("Scheme") == "SPIFFE"]
    if len(found) != 1:
        names = ", ".join(p["Arn"] for p in found) or "none"
        sys.exit(f"Expected exactly one SPIFFE workload identity provider, found: {names}. "
                 "Pass --provider-arn to choose one.")
    return iam.get_workload_identity_provider(WorkloadIdentityProviderArn=found[0]["Arn"])


def subject_pattern(provider, account, region):
    """SPIFFE identifier pattern for every runtime named RUNTIME_NAME, per AWS's definitions."""
    domain = provider["WorkloadIdentityDomain"]
    prefix = f"{account}/" if provider["ResourceScope"] == "ORGANIZATION" else ""
    return f"spiffe://{domain}/{prefix}{region}/bedrock-agentcore/runtime/{RUNTIME_NAME}/{RUNTIME_NAME}-*"


def bucket_policy(mode, bucket, role_arn, subject, issuer):
    resource = f"arn:aws:s3:::{bucket}/protected/*"
    allow = {
        "Sid": "AllowDemoAgentIdentity",
        "Effect": "Allow",
        "Principal": {"AWS": role_arn},
        "Action": "s3:GetObject",
        "Resource": resource,
        "Condition": {
            "StringLike": {"aws:OriginIdentity/Subject": subject},
            "StringEquals": {"aws:OriginIdentity/Issuer": issuer},
        },
    }
    statements = [allow]
    if mode == "safe":
        statements += [
            {
                "Sid": "DenyRoleWithoutDemoAgentIdentity",
                "Effect": "Deny",
                "Principal": {"AWS": role_arn},
                "Action": "s3:GetObject",
                "Resource": resource,
                "Condition": {"StringNotLike": {"aws:OriginIdentity/Subject": subject}},
            },
            {
                "Sid": "DenyRoleWithOtherProvider",
                "Effect": "Deny",
                "Principal": {"AWS": role_arn},
                "Action": "s3:GetObject",
                "Resource": resource,
                "Condition": {"StringNotEquals": {"aws:OriginIdentity/Issuer": issuer}},
            },
        ]
    return {"Version": "2012-10-17", "Statement": statements}


def build_agent_zip():
    """Vendor the AgentCore SDK for Linux/Python 3.13 and zip it with main.py."""
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    pkg = BUILD_DIR / "pkg"
    pkg.mkdir(parents=True)
    log("vendoring bedrock-agentcore for linux-arm64/python3.13 (takes a minute) ...")
    # AgentCore Runtimes run on ARM64 by default. The first real run of this demo
    # failed with "Your artifact contains binary files that are incompatible with
    # Linux ARM64" when built for x86_64: the SDK depends on pydantic_core, which is
    # compiled. (The lab's main agent bundles only pure-Python boto3, so it never
    # hit this.) --no-warn-conflicts hides pip's warnings about packages in YOUR
    # global Python, which have nothing to do with this isolated --target bundle.
    cmd = [sys.executable, "-m", "pip", "install", "--quiet", "--no-compile", "--no-warn-conflicts",
           "--target", str(pkg), "--platform", "manylinux2014_aarch64", "--implementation", "cp",
           "--python-version", "3.13", "--only-binary=:all:", "-r", str(AGENT_SRC / "requirements.txt")]
    subprocess.run(cmd, check=True)
    for junk in list(pkg.rglob("__pycache__")):
        shutil.rmtree(junk, ignore_errors=True)
    shutil.copy2(AGENT_SRC / "main.py", pkg / "main.py")
    zip_path = BUILD_DIR / "agent.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(pkg.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(pkg).as_posix())
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()[:16]
    return zip_path, digest


def put_bucket_policy(s3, bucket, policy, iam=None, role_name=None):
    """Set the bucket policy, and make sure S3 bound it to the CURRENT role.

    Two real failures, both from re-creating the role under the same name:
      1. S3 rejects a policy naming a seconds-old role ("Invalid principal"). Retry.
      2. Worse, silent: S3 stores a role's unique ID (AROA...), not its name. Right after
         teardown + setup, S3 once bound the policy to the OLD, deleted role's ID. The
         policy then named no live role, so the safe Denies matched nothing and verify
         reported without-identity=ALLOWED in safe mode. Passing iam + role_name makes
         this function check the stored principal and re-apply until it's the live role.
    """
    want_id = iam.get_role(RoleName=role_name)["Role"]["RoleId"] if iam and role_name else None
    for attempt in range(1, 19):
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
        except ClientError as e:
            if e.response["Error"]["Code"] == "MalformedPolicy" and "principal" in str(e).lower() and attempt < 18:
                log("bucket policy names a role that hasn't propagated yet; retrying in 10s ...")
                time.sleep(10)
                continue
            raise
        if not want_id:
            return
        stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        principals = {json.dumps(st.get("Principal")) for st in stored["Statement"]}
        # A principal stored as a bare AROA... ID means S3 couldn't map it to a live role.
        stale = [p for p in principals if "AROA" in p and want_id not in p]
        if not stale:
            return
        log(f"S3 bound the policy to a deleted role's ID ({stale[0]}), not the current role; re-applying in 10s ...")
        time.sleep(10)
    sys.exit("S3 kept binding the bucket policy to a stale role ID. Wait a few minutes and run set-mode again.")


def wait_runtime(ctl, runtime_id, want="READY", timeout=900):
    start = time.time()
    while time.time() - start < timeout:
        try:
            status = ctl.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
        except ClientError as e:
            if want == "DELETED" and e.response["Error"]["Code"] == "ResourceNotFoundException":
                return "DELETED"
            raise
        if status == want:
            return status
        if status.endswith("FAILED"):
            sys.exit(f"Runtime entered {status}. Check the build-logs stream under "
                     f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT in CloudWatch.")
        log(f"runtime status: {status} ...")
        time.sleep(15)
    sys.exit(f"Timed out waiting for runtime to reach {want}.")


# ----------------------------------------------------------------------------
# commands
# ----------------------------------------------------------------------------

def invoke_agent(c, state, attempts=10, payload=None):
    """Invoke the demo agent once and return its JSON result (both read attempts)."""
    for attempt in range(1, attempts + 1):
        try:
            resp = c["data"].invoke_agent_runtime(
                agentRuntimeArn=state["runtime_arn"],
                runtimeSessionId=f"wi-demo-{uuid.uuid4().hex}",
                payload=json.dumps(payload or {"probe": True}).encode())
            return json.loads(resp["response"].read())
        except ClientError as e:
            # AWS documents a few minutes of AccessDeniedException after a template
            # is created or changed, while the change propagates.
            if e.response["Error"]["Code"] == "AccessDeniedException" and attempt < attempts:
                log(f"invoke denied (attempt {attempt}/{attempts}); template may still be propagating, retrying in 30s")
                time.sleep(30)
                continue
            raise


def cmd_setup(args):
    state = load_state()
    if state.get("runtime_id"):
        sys.exit("A demo runtime already exists (see .wi_demo_state.json). Run teardown first.")
    c = clients(args.region)
    account = c["sts"].get_caller_identity()["Account"]
    provider = find_provider(c["iam"], args.provider_arn)
    org_scoped = provider["ResourceScope"] == "ORGANIZATION"
    log(f"provider: {provider['Arn']} ({provider['ResourceScope']}, domain {provider['WorkloadIdentityDomain']})")
    state.update(region=args.region, account=account, provider_arn=provider["Arn"])

    # 1. Template, from AWS's AgentCore Runtime definition.
    definition = "runtime/org-provider-account-template-default:1" if org_scoped else "runtime/account-provider-default:1"
    replacement = {"Name": {"Values": [TEMPLATE_NAME]},
                   "WorkloadIdentityProviderArn": {"Values": [provider["Arn"]]}}
    if org_scoped:
        replacement["PathPrefix"] = {"Values": [account]}
    tpl = c["iam"].create_workload_identity_template(
        TemplateDefinition={"TemplateDefinitionArn": DEFINITION_PREFIX + definition, "ReplacementValues": replacement},
        Tags=[{"Key": k, "Value": v} for k, v in TAGS.items()],
    )
    state["template_arn"] = tpl["Arn"]
    save_state(state)
    log(f"template: {tpl['Arn']}  (path pattern: {tpl.get('PathPattern')})")

    # 2. Bucket with the protected object.
    bucket = f"acp-lab-wi-demo-{account}-{secrets.token_hex(3)}"
    if args.region == "us-east-1":
        c["s3"].create_bucket(Bucket=bucket)
    else:
        c["s3"].create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": args.region})
    state["bucket"] = bucket
    save_state(state)
    c["s3"].put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    c["s3"].put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in TAGS.items()]})
    c["s3"].put_object(Bucket=bucket, Key=PROTECTED_KEY,
                       Body=b"Workload identity demo: only the acp_lab_wi_demo agent should be able to read this.\n")
    log(f"bucket: {bucket}")

    # 3. Execution role. Its own policy already grants read on the protected object.
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}
    role = c["iam"].create_role(RoleName=ROLE_NAME, AssumeRolePolicyDocument=json.dumps(trust),
                                Description="Execution role for the AgentCore workload identity demo agent.",
                                Tags=[{"Key": k, "Value": v} for k, v in TAGS.items()])["Role"]
    state["role_name"], state["role_arn"] = ROLE_NAME, role["Arn"]
    save_state(state)
    c["iam"].put_role_policy(RoleName=ROLE_NAME, PolicyName="demo-permissions", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Sid": "ReadProtectedObject", "Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/protected/*"},
            {"Sid": "WriteOwnLogs", "Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{args.region}:{account}:log-group:/aws/bedrock-agentcore/*"},
            # For the jwt-svid check only: a JWT-SVID for the lab-only audience and
            # nothing else. Pattern from AWS's AgentCore workload identity docs.
            {"Sid": "GetJwtSvidForDemoAudience", "Effect": "Allow",
             "Action": "sts:GetWebIdentityToken", "Resource": "*",
             "Condition": {"ForAllValues:StringEquals": {"sts:IdentityTokenAudience": [JWT_AUDIENCE]},
                           "Null": {"sts:IdentityTokenAudience": "false"}}}]}))
    log(f"role: {role['Arn']}")

    # 4. Bucket policy for the chosen mode.
    state["subject_pattern"] = subject_pattern(provider, account, args.region)
    state["mode"] = args.mode
    put_bucket_policy(c["s3"], bucket,
                      bucket_policy(args.mode, bucket, role["Arn"], state["subject_pattern"], provider["Arn"]),
                      iam=c["iam"], role_name=ROLE_NAME)
    save_state(state)
    log(f"bucket policy mode: {args.mode}  (subject pattern {state['subject_pattern']})")

    # 5. Agent code.
    zip_path, digest = build_agent_zip()
    code_key = f"code/agent-{digest}.zip"
    c["s3"].upload_file(str(zip_path), bucket, code_key)
    log(f"uploaded agent code: s3://{bucket}/{code_key} ({zip_path.stat().st_size // 1024} KB)")

    # 6. Runtime with the template attached. Retry while the new role propagates.
    request = dict(
        agentRuntimeName=RUNTIME_NAME,
        description="AgentCore pentest lab: workload identity demo agent (created by wi_demo.py).",
        agentRuntimeArtifact={"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": code_key}},
            "runtime": "PYTHON_3_13", "entryPoint": ["main.py"]}},
        roleArn=role["Arn"],
        networkConfiguration={"networkMode": "PUBLIC"},
        protocolConfiguration={"serverProtocol": "HTTP"},
        platformVersion="V2",
        environmentVariables={"WI_DEMO_BUCKET": bucket, "WI_DEMO_KEY": PROTECTED_KEY},
        workloadIdentityTemplateArn=tpl["Arn"],
        tags=TAGS,
    )
    for attempt in range(1, 9):
        try:
            rt = c["ctl"].create_agent_runtime(**request)
            break
        except ClientError as e:
            msg = e.response["Error"].get("Message", "")
            if e.response["Error"]["Code"] in ("ValidationException", "AccessDeniedException") and attempt < 8 \
                    and ("role" in msg.lower() or "assume" in msg.lower()):
                log(f"waiting for the new IAM role to propagate ({msg[:120]}) ...")
                time.sleep(10)
                continue
            raise
    state["runtime_id"], state["runtime_arn"] = rt["agentRuntimeId"], rt["agentRuntimeArn"]
    save_state(state)
    log(f"runtime: {rt['agentRuntimeArn']} -- waiting for READY (usually a few minutes)")
    wait_runtime(c["ctl"], rt["agentRuntimeId"])
    log("setup complete. Next: python scripts/workload_identity/wi_demo.py verify")


def cmd_verify(args):
    state = load_state()
    if not state.get("runtime_arn"):
        sys.exit("No demo runtime in state. Run setup first.")
    c = clients(state["region"])
    expected = {"vulnerable": ("ALLOWED", "ALLOWED"), "safe": ("ALLOWED", "DENIED")}[state["mode"]]
    result = invoke_agent(c, state, args.attempts)
    w, wo = result["with_identity"], result["without_identity"]
    print()
    print(f"  bucket policy mode : {state['mode']}")
    print(f"  object             : s3://{result['bucket']}/{result['key']}")
    print(f"  with identity      : {w['result']:8} {w.get('error_code', '')}")
    print(f"  without identity   : {wo['result']:8} {wo.get('error_code', '')}")
    print(f"  expected           : with={expected[0]}, without={expected[1]}")
    print()
    if (w["result"], wo["result"]) != expected:
        print("  UNEXPECTED: results don't match this mode. If the template or bucket policy")
        print("  changed in the last few minutes, wait and run verify again.")
    elif state["mode"] == "vulnerable":
        print("  FINDING: the bucket policy names the agent's identity, but a call made with the")
        print("  execution role's credentials WITHOUT the identity still read the object. The")
        print("  identity-based Allow restricts nothing, because the role's own IAM policy already")
        print("  grants access. Fix: python scripts/workload_identity/wi_demo.py set-mode safe")
    else:
        print("  PASS: only the call carrying the agent's identity could read the object. The Deny")
        print("  on the execution role without a matching identity closed the gap.")
    if args.out_file:
        with open(args.out_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "mode": state["mode"],
                                 "expected": expected, "result": result}) + "\n")
        log(f"appended result to {args.out_file}")


def cmd_wrong_identity(args):
    """Test 2: point the bucket policy at a DIFFERENT agent's identity, in both modes.

    If the identity condition really controls access, naming the wrong agent must
    change the result. It does in the safe policy (both reads get denied). In the
    vulnerable policy it changes nothing, which shows that policy's identity
    condition never mattered. The correct policy is restored afterwards.
    """
    state = load_state()
    if not state.get("runtime_arn"):
        sys.exit("No demo runtime in state. Run setup first.")
    c = clients(state["region"])
    real = state["subject_pattern"]
    decoy = real.replace(f"/{RUNTIME_NAME}/{RUNTIME_NAME}-*", "/not_this_agent/not_this_agent-*")
    expected = {"vulnerable": ("ALLOWED", "ALLOWED"), "safe": ("DENIED", "DENIED")}
    log(f"real identity pattern : {real}")
    log(f"decoy pattern used    : {decoy}")
    rows = []
    try:
        for mode in ("vulnerable", "safe"):
            put_bucket_policy(c["s3"], state["bucket"], bucket_policy(
                mode, state["bucket"], state["role_arn"], decoy, state["provider_arn"]),
                iam=c["iam"], role_name=state["role_name"])
            time.sleep(15)  # let the S3 policy change take effect
            r = invoke_agent(c, state)
            rows.append((mode, r["with_identity"]["result"], r["without_identity"]["result"]))
    finally:
        put_bucket_policy(c["s3"], state["bucket"], bucket_policy(
            state["mode"], state["bucket"], state["role_arn"], real, state["provider_arn"]),
            iam=c["iam"], role_name=state["role_name"])
        log(f"restored the correct '{state['mode']}' policy")
    print()
    print("  policy naming the WRONG agent | with identity | without identity | expected")
    ok = True
    for mode, w, wo in rows:
        exp = expected[mode]
        ok &= (w, wo) == exp
        print(f"  {mode:30} | {w:13} | {wo:16} | {exp[0]}/{exp[1]}")
    print()
    if not ok:
        print("  UNEXPECTED: results don't match. Wait a minute and run wrong-identity again.")
    else:
        print("  CONFIRMED: in the safe policy, naming the wrong agent blocked the agent too, so the")
        print("  identity condition is really being checked. In the vulnerable policy, naming the")
        print("  wrong agent changed nothing: the identity condition never affected access.")


def cmd_cloudtrail(args):
    """Test 3: read AWS's own CloudTrail record of the credentials issued per invocation.

    What this shows: AWS issues an identity-carrying credential on every invocation.
    What it does NOT show: whether the agent USES the plain execution-role sessions that
    sit alongside it. CloudTrail can't see that. `verify` (check 1) is what shows it.

    Events are grouped by roleSessionName. Sessions named AgentCore-MicroVM-* are
    invocations (one per microVM that ran the agent). Everything else
    (BedrockAgentCore-*, snapstart-build-*) is AgentCore preparing the Runtime, with no
    agent code running, so it's counted separately and left out of the verdict. The first
    version of this check lumped them together and reported "18 plain sessions", which
    overstated how many plain credentials the running agent held.
    """
    state = load_state()
    if not state.get("role_arn"):
        sys.exit("No demo role in state. Run setup first.")
    ct = boto3.client("cloudtrail", region_name=state["region"])
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": state["role_arn"]}],
        PaginationConfig={"MaxItems": 500})
    setup_sessions = 0
    sessions = {}  # roleSessionName -> {"time", "plain", "identity", "requested_by"}
    for page in pages:
        for ev in page["Events"]:
            if ev["EventName"] != "AssumeRole":
                continue
            rec = json.loads(ev["CloudTrailEvent"])
            ui = rec.get("userIdentity") or {}
            name = (rec.get("requestParameters") or {}).get("roleSessionName", "")
            if not name.startswith("AgentCore-MicroVM-"):
                setup_sessions += 1
                continue
            s = sessions.setdefault(name, {"time": ev["EventTime"], "plain": 0, "identity": None, "requested_by": None})
            s["time"] = min(s["time"], ev["EventTime"])
            if ui.get("onBehalfOf"):
                s["identity"] = ui["onBehalfOf"]
                s["requested_by"] = ui.get("type")
            else:
                s["plain"] += 1
    ordered = sorted(sessions.items(), key=lambda kv: kv[1]["time"])
    with_id = [(n, s) for n, s in ordered if s["identity"]]
    plain_total = sum(s["plain"] for _, s in ordered)
    print()
    print(f"  AssumeRole events for {state['role_arn']}")
    print(f"    setup/build sessions skipped (no agent code running): {setup_sessions}")
    print(f"    invocation sessions (AgentCore-MicroVM-*):            {len(ordered)}")
    print()
    for name, s in ordered:
        flag = "YES" if s["identity"] else "NO "
        print(f"    {s['time']:%Y-%m-%d %H:%M:%S}  {name:40} identity credential: {flag}   plain role sessions: {s['plain']}")
    if with_id:
        ob = with_id[-1][1]["identity"]
        print()
        print(f"    identity subject : {ob.get('subject')}")
        print(f"    issuer           : {ob.get('issuer')}")
        print(f"    requested by a   : {with_id[-1][1]['requested_by']} session (consistent with the SDK signing the request with its plain role credentials)")
    print()
    print(f"  {len(with_id)} of {len(ordered)} invocation sessions received an identity-carrying credential.")
    print(f"  {plain_total} plain execution-role sessions were issued inside those invocations.")
    print()
    if not ordered:
        print("  No invocation sessions found yet. CloudTrail can lag up to ~15 minutes behind an")
        print("  invocation; run verify, wait, and try again.")
    elif len(with_id) == len(ordered):
        print("  CONFIRMED: AWS issued the agent's identity credential on every invocation. Plain")
        print("  role sessions were issued alongside it, which fits AWS's documented preview")
        print("  limitation that the agent also holds its execution role's credentials without the")
        print("  identity. CloudTrail can't show whether the agent USES those plain credentials;")
        print("  run `verify` (check 1) for that.")
    else:
        print("  UNEXPECTED: some invocation sessions have no identity credential. Recent sessions may")
        print("  not have reached CloudTrail yet (lag up to ~15 minutes); wait and run it again.")


def cmd_keys(args):
    """Test 4: which of the credentials AWS issued is the agent actually holding?

    Each invocation produces three AssumeRole records in CloudTrail (two plain, one
    carrying the identity). This asks the running agent for the access key ID of each of
    its two credential sets, then looks those IDs up in CloudTrail's responseElements.
    Access key IDs of temporary credentials are not secrets.

    RESULT WHEN THIS WAS FIRST RUN (2026-12-28): neither key the agent holds matched ANY
    of the three AssumeRole records, even with all three already in CloudTrail. The agent
    gets its credentials by a route CloudTrail doesn't log as AssumeRole:
      - its plain credentials come from the microVM metadata service (boto3 method
        'iam-role'), which serves a key that isn't any of the logged AssumeRole keys;
      - its identity credentials come from the SDK's GetIAMWorkloadIdentityCredentials
        exchange (boto3 method 'agentcore-workload-identity'), not from the logged
        identity AssumeRole directly.
    So CloudTrail can't link a key the agent holds to a specific AssumeRole record. Use
    --wait 0 to just print the agent's key IDs and credential methods without polling.
    """
    state = load_state()
    if not state.get("runtime_arn"):
        sys.exit("No demo runtime in state. Run setup first.")
    c = clients(state["region"])
    result = invoke_agent(c, state, payload={"diagnostics": True})
    diag = result.get("diagnostics")
    if not diag:
        sys.exit("The deployed agent doesn't return diagnostics. It was built before this check "
                 "existed: run teardown, then setup, to deploy the current agent code.")
    held = {"with identity": diag["with_identity"], "without identity": diag["without_identity"]}
    print()
    for label, info in held.items():
        print(f"  agent's '{label}' client holds key {info['access_key_id']}  (boto3 method: {info['credential_method']})")

    ct = boto3.client("cloudtrail", region_name=state["region"])
    deadline = time.time() + args.wait * 60
    found = {}
    while True:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": state["role_arn"]}],
            PaginationConfig={"MaxItems": 500})
        events = []
        for page in pages:
            for ev in page["Events"]:
                if ev["EventName"] != "AssumeRole":
                    continue
                rec = json.loads(ev["CloudTrailEvent"])
                ui = rec.get("userIdentity") or {}
                key = ((rec.get("responseElements") or {}).get("credentials") or {}).get("accessKeyId")
                events.append({"key": key, "time": rec.get("eventTime"), "type": ui.get("type"),
                               "identity": bool(ui.get("onBehalfOf")),
                               "session": (rec.get("requestParameters") or {}).get("roleSessionName")})
        by_key = {e["key"]: e for e in events if e["key"]}
        found = {label: by_key.get(info["access_key_id"]) for label, info in held.items()}
        if all(found.values()) or time.time() > deadline:
            break
        log("CloudTrail hasn't recorded this invocation yet (it can lag up to ~15 minutes); checking again in 30s ...")
        time.sleep(30)

    print()
    for label, ev in found.items():
        if ev:
            kind = "carrying the agent's identity" if ev["identity"] else "plain execution-role session"
            print(f"  '{label}' client  ->  CloudTrail {ev['time']}  {ev['type']:11}  {kind}")
        else:
            print(f"  '{label}' client  ->  not found in CloudTrail within {args.wait} minutes")
    matched = [e for e in found.values() if e]
    if matched:
        session = matched[0]["session"]
        print()
        print(f"  All AssumeRole records for session {session}:")
        held_keys = {i["access_key_id"] for i in held.values()}
        for e in sorted((e for e in events if e["session"] == session), key=lambda e: e["time"]):
            who = next((lbl for lbl, i in held.items() if i["access_key_id"] == e["key"]), None)
            kind = "identity" if e["identity"] else "plain   "
            print(f"    {e['time']}  {e['type']:11}  {kind}  {'held by the agent as: ' + who if who else 'not held by either of the agent clients'}")
    print()
    if all(found.values()):
        plain_unheld = [e for e in events if matched and e["session"] == matched[0]["session"]
                        and not e["identity"] and e["key"] not in held_keys]
        print("  CONFIRMED by key ID, not by assumption:")
        print(f"    - the agent's 'with identity' client holds the identity-carrying credential: {found['with identity']['identity']}")
        print(f"    - the agent's 'without identity' client holds a plain execution-role credential: {not found['without identity']['identity']}")
        print(f"    - plain sessions in this invocation NOT held by either client: {len(plain_unheld)}"
              " (held by something else in the microVM, purpose not shown by the logs)")


def cmd_jwt_svid(args):
    """Test 5: the SPIFFE side. Get a JWT-SVID from the agent and verify it like an outside service.

    Inside AWS, the agent's identity rides on an IAM role session. Outside AWS, it proves
    the same identity with a JWT-SVID, signed with the provider's IAM-managed key. This
    asks the agent to request one with each of its two credential sets, then verifies the
    token here the way a relying party would: against the provider's OIDC JWKS, and
    separately against its SPIFFE bundle. Two negative controls (tampered signature,
    wrong audience) prove the verification can actually fail. The token is never
    printed or saved; only its claims are shown.
    """
    try:
        import jwt  # PyJWT
    except ImportError:
        sys.exit("This check needs PyJWT with crypto support: pip install \"pyjwt[crypto]\"")
    import fnmatch
    import urllib.request

    state = load_state()
    if not state.get("runtime_arn"):
        sys.exit("No demo runtime in state. Run setup first.")
    c = clients(state["region"])
    result = invoke_agent(c, state, payload={"jwt_svid": {"audience": JWT_AUDIENCE}})
    if "result" not in result.get("with_identity", {}):
        sys.exit("The deployed agent doesn't support this check. It was built before it existed: "
                 "run teardown, then setup, to deploy the current agent code.")
    w, wo = result["with_identity"], result["without_identity"]
    print()
    print(f"  JWT-SVID request, identity-carrying credentials : {w['result']}")
    print(f"  JWT-SVID request, plain role credentials        : {wo['result']}"
          + (f"  ({wo.get('error_code')}: {wo.get('message')})" if wo["result"] != "ISSUED" else ""))
    if w["result"] != "ISSUED":
        print(f"\n  The identity request failed: {w.get('error_code')}: {w.get('message')}")
        if w.get("error_code") == "AccessDenied":
            print("  If setup ran before this check existed, the role lacks sts:GetWebIdentityToken:")
            print("  run teardown, then setup.")
        sys.exit(1)
    token = w["token"]

    def get_json(url):
        with urllib.request.urlopen(url, timeout=15) as resp:
            return json.loads(resp.read())

    signers = c["iam"].get_workload_identity_provider(
        WorkloadIdentityProviderArn=state["provider_arn"])["OutboundSigners"]
    issuer = signers["OidcIssuerUri"]
    kid = jwt.get_unverified_header(token).get("kid")
    discovery = get_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    routes = {
        "OIDC JWKS (what an API or MCP server uses)": get_json(discovery["jwks_uri"]),
        "SPIFFE bundle (what a SPIFFE-aware mesh uses)": get_json(signers["BundleEndpointUrl"]),
    }

    def verify(tok, jwks, audience):
        key = next(k for k in jwt.PyJWKSet.from_dict(jwks).keys if k.key_id == kid)
        return jwt.decode(tok, key.key, algorithms=["RS256"], audience=audience, issuer=issuer,
                          leeway=30, options={"require": ["sub", "aud", "iss", "iat", "exp", "jti"]})

    print()
    claims = None
    for name, jwks in routes.items():
        try:
            claims = verify(token, jwks, JWT_AUDIENCE)
            print(f"  verified via {name}: signature, issuer, audience, expiry all valid")
        except Exception as e:  # noqa: BLE001 - report any verification failure
            print(f"  FAILED via {name}: {type(e).__name__}: {e}")
            claims = None
            break

    header, payload_b64, sig = token.split(".")
    i = len(sig) // 2
    tampered = ".".join([header, payload_b64, sig[:i] + ("A" if sig[i] != "A" else "B") + sig[i + 1:]])
    controls = []
    for label, tok, aud in [("tampered signature", tampered, JWT_AUDIENCE),
                            ("wrong audience", token, "https://some-other-service.invalid")]:
        try:
            verify(tok, routes["OIDC JWKS (what an API or MCP server uses)"], aud)
            controls.append((label, "ACCEPTED", "-"))
        except Exception as e:  # noqa: BLE001
            controls.append((label, "REJECTED", type(e).__name__))
    print()
    for label, outcome, why in controls:
        print(f"  negative control, {label:18}: {outcome}  {why}")

    if claims:
        sub_ok = fnmatch.fnmatchcase(claims["sub"], state["subject_pattern"])
        print()
        print(f"  sub : {claims['sub']}")
        print(f"        matches the agent's identity pattern: {sub_ok}")
        print(f"  iss : {claims['iss']}")
        print(f"  aud : {claims['aud']}")
        print(f"  life: {claims['exp'] - claims['iat']} seconds   jti: {claims['jti']}")
        print(f"  claims present: {sorted(claims)}")
    print()
    ok = (claims is not None and sub_ok and wo["result"] != "ISSUED"
          and all(outcome == "REJECTED" for _, outcome, _ in controls))
    if ok:
        print("  CONFIRMED: the agent proved its SPIFFE identity to an outside verifier. The token")
        print("  verified against both the OIDC JWKS and the SPIFFE bundle, its subject is the agent's")
        print("  identity, and the verifier rejected a tampered token and a wrong audience. The plain")
        print("  role credentials could not get a JWT-SVID at all: outside AWS, they can't pass as")
        print("  the agent. Inside AWS, as verify showed, they can still read what the role allows.")
    else:
        print("  UNEXPECTED: one of the results above isn't what this check expects.")


def cmd_add_agent(args):
    """Create a SECOND demo Runtime (acp_lab_wi_demo_b) sharing the first one's template, role,
    bucket and code. Used by two-agents to test whether each agent gets its own identity."""
    state = load_state()
    if not state.get("runtime_id"):
        sys.exit("No demo runtime in state. Run setup first.")
    if state.get("second_runtime_id"):
        sys.exit("The second agent already exists (see status).")
    c = clients(state["region"])
    listing = c["s3"].list_objects_v2(Bucket=state["bucket"], Prefix="code/").get("Contents", [])
    if not listing:
        sys.exit("The first agent's code isn't in the bucket. Run teardown, then setup.")
    code_key = listing[0]["Key"]
    rt = c["ctl"].create_agent_runtime(
        agentRuntimeName=SECOND_RUNTIME_NAME,
        description="AgentCore pentest lab: second workload identity demo agent (created by wi_demo.py).",
        agentRuntimeArtifact={"codeConfiguration": {
            "code": {"s3": {"bucket": state["bucket"], "prefix": code_key}},
            "runtime": "PYTHON_3_13", "entryPoint": ["main.py"]}},
        roleArn=state["role_arn"],
        networkConfiguration={"networkMode": "PUBLIC"},
        protocolConfiguration={"serverProtocol": "HTTP"},
        platformVersion="V2",
        environmentVariables={"WI_DEMO_BUCKET": state["bucket"], "WI_DEMO_KEY": PROTECTED_KEY},
        workloadIdentityTemplateArn=state["template_arn"],
        tags=TAGS,
    )
    state["second_runtime_id"], state["second_runtime_arn"] = rt["agentRuntimeId"], rt["agentRuntimeArn"]
    save_state(state)
    log(f"second runtime: {rt['agentRuntimeArn']} -- waiting for READY")
    wait_runtime(c["ctl"], rt["agentRuntimeId"])
    log("second agent ready. Next: python scripts/workload_identity/wi_demo.py two-agents")


def _jwt_sub(token):
    """The sub claim of a JWT, read WITHOUT verifying it (the jwt-svid check does the verifying)."""
    import base64
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["sub"]


def cmd_two_agents(args):
    """Test 6: do two agents get different identities, and does a policy tell them apart?

    Both Runtimes share one template and one execution role. Step 1 compares the two agents'
    SPIFFE subjects (from a JWT-SVID each requests). Step 2 changes the bucket policy through
    three variants and records which agent can read the object in each. The original policy
    is restored at the end.
    """
    import fnmatch
    state = load_state()
    if not state.get("second_runtime_arn"):
        sys.exit("No second agent. Run add-agent first.")
    c = clients(state["region"])
    first = {"runtime_arn": state["runtime_arn"]}
    second = {"runtime_arn": state["second_runtime_arn"]}

    print("\n  Step 1: do the two agents get different SPIFFE identities?")
    subs = {}
    for label, target in (("A (acp_lab_wi_demo)", first), ("B (acp_lab_wi_demo_b)", second)):
        res = invoke_agent(c, target, payload={"jwt_svid": {"audience": JWT_AUDIENCE}})
        w = res.get("with_identity", {})
        if w.get("result") != "ISSUED":
            sys.exit(f"  Agent {label}: token request failed: {w.get('error_code')}: {w.get('message')}")
        subs[label] = _jwt_sub(w["token"])
        print(f"    agent {label}\n      sub = {subs[label]}")
    a_sub, b_sub = subs.values()
    print(f"    subjects differ: {a_sub != b_sub}")

    broad = state["subject_pattern"].rsplit("/runtime/", 1)[0] + "/runtime/*"
    variants = [
        ("vulnerable (Allow only)", "vulnerable", state["subject_pattern"]),
        ("safe, pattern names agent A only", "safe", state["subject_pattern"]),
        ("safe, pattern ends /runtime/*", "safe", broad),
    ]
    print("\n  Step 2: which agent can read the object under each bucket policy?")
    print(f"    {'bucket policy':36} {'A with id':10} {'A no id':9} {'B with id':10} {'B no id':9}")
    original = (state["mode"], state["subject_pattern"])
    try:
        for name, mode, pattern in variants:
            put_bucket_policy(c["s3"], state["bucket"], bucket_policy(
                mode, state["bucket"], state["role_arn"], pattern, state["provider_arn"]),
                iam=c["iam"], role_name=state["role_name"])
            time.sleep(15)  # let the new policy take effect
            ra, rb = invoke_agent(c, first), invoke_agent(c, second)
            print(f"    {name:36} {ra['with_identity']['result']:10} {ra['without_identity']['result']:9} "
                  f"{rb['with_identity']['result']:10} {rb['without_identity']['result']:9}")
    finally:
        put_bucket_policy(c["s3"], state["bucket"], bucket_policy(
            original[0], state["bucket"], state["role_arn"], original[1], state["provider_arn"]),
            iam=c["iam"], role_name=state["role_name"])
        log(f"restored bucket policy: {original[0]}")
    print(f"\n  Pattern for agent A : {state['subject_pattern']}")
    print(f"    matches B's subject: {fnmatch.fnmatchcase(b_sub, state['subject_pattern'])}")
    print(f"  Broad pattern        : {broad}")
    print(f"    matches A / B      : {fnmatch.fnmatchcase(a_sub, broad)} / {fnmatch.fnmatchcase(b_sub, broad)}")


def cmd_set_mode(args):
    state = load_state()
    if not state.get("bucket"):
        sys.exit("No demo bucket in state. Run setup first.")
    c = clients(state["region"])
    put_bucket_policy(c["s3"], state["bucket"], bucket_policy(
        args.mode, state["bucket"], state["role_arn"], state["subject_pattern"], state["provider_arn"]),
        iam=c["iam"], role_name=state["role_name"])
    state["mode"] = args.mode
    save_state(state)
    log(f"bucket policy set to '{args.mode}'. Allow a few seconds, then run verify.")


def cmd_status(args):
    state = load_state()
    if not state:
        log("nothing deployed (no state file).")
        return
    print(json.dumps(state, indent=2))
    if state.get("runtime_id"):
        c = clients(state["region"])
        try:
            print("runtime status:", c["ctl"].get_agent_runtime(agentRuntimeId=state["runtime_id"])["status"])
        except ClientError as e:
            print("runtime status:", e.response["Error"]["Code"])


def cmd_teardown(args):
    state = load_state()
    if not state:
        log("nothing to tear down (no state file).")
        return
    c = clients(state["region"])

    def gone(e):
        return e.response["Error"]["Code"] in ("ResourceNotFoundException", "NoSuchEntity", "NoSuchBucket",
                                               "NoSuchEntityException")

    # Order matters: delete the runtime BEFORE its template. Deleting a template
    # first makes every invocation of a runtime that uses it fail.
    if state.get("second_runtime_id"):
        try:
            c["ctl"].delete_agent_runtime(agentRuntimeId=state["second_runtime_id"])
            log("deleting second runtime ...")
            wait_runtime(c["ctl"], state["second_runtime_id"], want="DELETED")
        except ClientError as e:
            if not gone(e):
                raise
        state.pop("second_runtime_id"), state.pop("second_runtime_arn", None)
        save_state(state)
        log("second runtime deleted")
    if state.get("runtime_id"):
        try:
            c["ctl"].delete_agent_runtime(agentRuntimeId=state["runtime_id"])
            log("deleting runtime ...")
            wait_runtime(c["ctl"], state["runtime_id"], want="DELETED")
        except ClientError as e:
            if not gone(e):
                raise
        state.pop("runtime_id"), state.pop("runtime_arn", None)
        save_state(state)
        log("runtime deleted")
    if state.get("template_arn"):
        try:
            c["iam"].delete_workload_identity_template(WorkloadIdentityTemplateArn=state["template_arn"])
        except ClientError as e:
            if not gone(e):
                raise
        state.pop("template_arn")
        save_state(state)
        log("template deleted")
    if state.get("role_name"):
        try:
            c["iam"].delete_role_policy(RoleName=state["role_name"], PolicyName="demo-permissions")
        except ClientError as e:
            if not gone(e):
                raise
        try:
            c["iam"].delete_role(RoleName=state["role_name"])
        except ClientError as e:
            if not gone(e):
                raise
        state.pop("role_name"), state.pop("role_arn", None)
        save_state(state)
        log("role deleted")
    if state.get("bucket"):
        try:
            boto3.resource("s3", region_name=state["region"]).Bucket(state["bucket"]).objects.all().delete()
            c["s3"].delete_bucket(Bucket=state["bucket"])
        except ClientError as e:
            if not gone(e):
                raise
        state.pop("bucket")
        save_state(state)
        log("bucket deleted")
    STATE_FILE.unlink(missing_ok=True)
    log("teardown complete")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("setup", help="create template, bucket, role, and the demo runtime")
    s.add_argument("--mode", choices=["vulnerable", "safe"], default="vulnerable")
    s.add_argument("--provider-arn", help="workload identity provider ARN (auto-detected if there's exactly one)")
    s.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    v = sub.add_parser("verify", help="invoke the demo agent and report which reads succeeded")
    v.add_argument("--attempts", type=int, default=10, help="retries while a new template propagates")
    v.add_argument("--out-file", help="append the result as a JSON line to this file")
    m = sub.add_parser("set-mode", help="switch the bucket policy between vulnerable and safe")
    m.add_argument("mode", choices=["vulnerable", "safe"])
    sub.add_parser("wrong-identity", help="test 2: point the policy at a different agent and compare")
    sub.add_parser("cloudtrail", help="test 3: show AWS's CloudTrail record of the agent's credentials")
    sub.add_parser("jwt-svid", help="test 5: get a JWT-SVID from the agent and verify it like an outside service")
    k = sub.add_parser("keys", help="test 4: match the agent's own credential key IDs against CloudTrail")
    k.add_argument("--wait", type=int, default=0,
                   help="minutes to poll CloudTrail for a match (default 0: a match was never found when tested)")
    sub.add_parser("add-agent", help="create a second demo agent sharing the first one's template and role")
    sub.add_parser("two-agents", help="test 6: compare the two agents' identities and what each policy lets through")
    sub.add_parser("status", help="show what's deployed")
    sub.add_parser("teardown", help="delete everything setup created, in a safe order")
    args = p.parse_args()
    {"setup": cmd_setup, "verify": cmd_verify, "set-mode": cmd_set_mode,
     "wrong-identity": cmd_wrong_identity, "cloudtrail": cmd_cloudtrail, "keys": cmd_keys,
     "jwt-svid": cmd_jwt_svid, "add-agent": cmd_add_agent, "two-agents": cmd_two_agents,
     "status": cmd_status, "teardown": cmd_teardown}[args.command](args)


if __name__ == "__main__":
    main()
