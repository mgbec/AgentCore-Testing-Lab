package lab.origin_identity_policy_test

# Unit tests for origin_identity_policy.rego. Run: opa test scripts/opa -v
# The first two fixtures are the exact policies wi_demo.py writes in its
# "vulnerable" and "safe" modes.

import data.lab.origin_identity_policy
import rego.v1

role := "arn:aws:iam::111122223333:role/acp-lab-wi-demo-runtime"

obj := "arn:aws:s3:::demo-bucket/protected/*"

subject := "spiffe://o-example.aws.internal/111122223333/us-east-1/bedrock-agentcore/runtime/acp_lab_wi_demo/acp_lab_wi_demo-*"

issuer := "arn:aws:iam::o-example:workload-identity-provider/Example"

allow_stmt := {
	"Sid": "AllowDemoAgentIdentity",
	"Effect": "Allow",
	"Principal": {"AWS": role},
	"Action": "s3:GetObject",
	"Resource": obj,
	"Condition": {
		"StringLike": {"aws:OriginIdentity/Subject": subject},
		"StringEquals": {"aws:OriginIdentity/Issuer": issuer},
	},
}

deny_subject := {
	"Sid": "DenyRoleWithoutDemoAgentIdentity",
	"Effect": "Deny",
	"Principal": {"AWS": role},
	"Action": "s3:GetObject",
	"Resource": obj,
	"Condition": {"StringNotLike": {"aws:OriginIdentity/Subject": subject}},
}

deny_issuer := {
	"Sid": "DenyRoleWithOtherProvider",
	"Effect": "Deny",
	"Principal": {"AWS": role},
	"Action": "s3:GetObject",
	"Resource": obj,
	"Condition": {"StringNotEquals": {"aws:OriginIdentity/Issuer": issuer}},
}

findings(policy) := fs if {
	fs := origin_identity_policy.deny with input as policy
}

has_severity(fs, sev) if {
	some f in fs
	startswith(f, sev)
}

test_vulnerable_policy_flagged_high if {
	fs := findings({"Version": "2012-10-17", "Statement": [allow_stmt]})
	has_severity(fs, "HIGH")
}

test_safe_policy_clean if {
	fs := findings({"Version": "2012-10-17", "Statement": [allow_stmt, deny_subject, deny_issuer]})
	count(fs) == 0
}

test_no_identity_conditions_not_in_scope if {
	plain := {"Effect": "Allow", "Principal": {"AWS": role}, "Action": "s3:GetObject", "Resource": obj}
	count(findings({"Statement": [plain]})) == 0
}

test_missing_issuer_condition_flagged if {
	no_issuer := json.remove(allow_stmt, ["Condition/StringEquals"])
	fs := findings({"Statement": [no_issuer, deny_subject, deny_issuer]})
	some f in fs
	contains(f, "without aws:OriginIdentity/Issuer")
}

test_subject_deny_but_no_issuer_deny_flagged_medium if {
	fs := findings({"Statement": [allow_stmt, deny_subject]})
	not has_severity(fs, "HIGH")
	some f in fs
	contains(f, "different provider")
}

test_deny_with_different_pattern_flagged if {
	other := json.patch(deny_subject, [{"op": "replace", "path": "/Condition/StringNotLike/aws:OriginIdentity~1Subject", "value": "spiffe://o-example.aws.internal/*"}])
	fs := findings({"Statement": [allow_stmt, other, deny_issuer]})
	some f in fs
	contains(f, "different identity pattern")
}

test_deny_on_other_principal_does_not_count if {
	other := json.patch(deny_subject, [{"op": "replace", "path": "/Principal/AWS", "value": "arn:aws:iam::111122223333:role/some-other-role"}])
	has_severity(findings({"Statement": [allow_stmt, other, deny_issuer]}), "HIGH")
}

test_deny_on_other_resource_does_not_count if {
	other := json.patch(deny_subject, [{"op": "replace", "path": "/Resource", "value": "arn:aws:s3:::some-other-bucket/*"}])
	has_severity(findings({"Statement": [allow_stmt, other, deny_issuer]}), "HIGH")
}

test_wildcard_action_deny_covers if {
	wide := json.patch(deny_subject, [{"op": "replace", "path": "/Action", "value": "s3:*"}])
	not has_severity(findings({"Statement": [allow_stmt, wide, deny_issuer]}), "HIGH")
}

test_condition_keys_case_insensitive if {
	lower_allow := json.patch(allow_stmt, [
		{"op": "remove", "path": "/Condition"},
		{"op": "add", "path": "/Condition", "value": {
			"StringLike": {"aws:originidentity/subject": subject},
			"StringEquals": {"aws:originidentity/issuer": issuer},
		}},
	])
	has_severity(findings({"Statement": [lower_allow]}), "HIGH")
}

test_principal_star_allow_accepts_role_deny if {
	star := json.patch(allow_stmt, [{"op": "replace", "path": "/Principal", "value": "*"}])
	count(findings({"Statement": [star, deny_subject, deny_issuer]})) == 0
}
