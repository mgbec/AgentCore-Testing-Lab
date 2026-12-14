package lab.iam_least_privilege

# OPA policy for the AgentCore pentest lab's overprivileged-tool target.
# See modules/vulnerable-lab/README.md ("Submodule 1: overprivileged-tool").
#
# WHAT THIS CHECKS: any IAM policy statement that is Effect=Allow and
# grants a wildcard action (e.g. "s3:*") combined with a wildcard
# resource ("*"). That combination is the textbook least-privilege
# violation this lab's overprivileged-tool target was built to
# demonstrate -- a tool whose actual job (list one bucket) needs
# s3:ListBucket/s3:GetObject on one bucket ARN, not account-wide s3:*.
#
# INPUT SHAPE: this policy expects `input` to be a single IAM policy
# document (the JSON shape returned by `aws iam get-role-policy
# --query PolicyDocument`), e.g.:
#   {
#     "Version": "2012-10-17",
#     "Statement": [
#       {"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Sid": "..."}
#     ]
#   }
#
# USAGE (see scripts/opa/check_iam_least_privilege.ps1 for the full
# fetch-then-evaluate flow against a live deployment):
#   opa eval -i policy.json -d iam_least_privilege.rego "data.lab.iam_least_privilege.deny"

import rego.v1

# A statement's actions, normalized to a list (IAM allows Action to be a
# single string OR a list of strings).
actions(stmt) := acts if {
	is_array(stmt.Action)
	acts := stmt.Action
}

actions(stmt) := [stmt.Action] if {
	is_string(stmt.Action)
}

resources(stmt) := res if {
	is_array(stmt.Resource)
	res := stmt.Resource
}

resources(stmt) := [stmt.Resource] if {
	is_string(stmt.Resource)
}

# Flags: Effect=Allow, wildcard action ("*" or "service:*"), wildcard
# resource ("*"). This is deliberately narrow -- a service-wide wildcard
# action is the specific pattern the lab's fixture demonstrates ("s3:*"),
# not every possible over-broad policy shape.
deny contains msg if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	some action in actions(stmt)
	endswith(action, ":*")
	some resource in resources(stmt)
	resource == "*"
	msg := sprintf(
		"Statement %q grants wildcard action %q on wildcard resource \"*\" -- scope this to the specific actions and resource ARN the tool actually needs.",
		[object.get(stmt, "Sid", "<no Sid>"), action],
	)
}

# Also flag the fully-unrestricted case: Action "*" (any service, any
# action) regardless of resource.
deny contains msg if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	some action in actions(stmt)
	action == "*"
	msg := sprintf(
		"Statement %q grants Action \"*\" (every action, every service) -- this is never least-privilege.",
		[object.get(stmt, "Sid", "<no Sid>")],
	)
}
