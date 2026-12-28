package lab.origin_identity_policy

# OPA policy for the AgentCore pentest lab's workload identity demo.
# See README.md "Agent and workload identity (IAM, preview): CLI demo".
#
# WHAT THIS CHECKS: a resource policy (e.g. an S3 bucket policy) that ALLOWS
# access based on an agent's identity (the aws:OriginIdentity/Subject
# condition key) without a matching DENY. Identity conditions only ADD
# access. If the principal's own IAM policy already grants the action, an
# identity-based Allow restricts nothing -- and during the preview the agent
# also holds its execution role's plain credentials, with no identity at all.
# Verified live in the lab: with an Allow-only policy, the agent's plain
# credentials read the protected object.
#
# FINDINGS (one string each, prefixed with a severity):
#   HIGH    Allow names an identity, but no Deny blocks the same principal when
#           the identity is missing or wrong (StringNotLike / StringNotEquals on
#           aws:OriginIdentity/Subject, covering the same actions and resources).
#   MEDIUM  Such a Deny exists, but its identity pattern differs from the Allow's,
#           so the two statements don't describe the same agent.
#   MEDIUM  Allow names an identity but not its provider (aws:OriginIdentity/Issuer).
#           AWS: an identifier is unique only within its provider, so match both.
#   MEDIUM  No Deny blocks the principal when the identity comes from a different
#           provider (StringNotEquals / StringNotLike on aws:OriginIdentity/Issuer).
#
# INPUT SHAPE: one resource policy document, e.g. the JSON in
#   aws s3api get-bucket-policy --bucket <name> --query Policy --output text
#
# KNOWN LIMITS (deliberately simple, documented rather than hidden):
#   - Only AWS principals are compared (Principal "*" or {"AWS": ...}).
#   - Action/Resource coverage uses glob matching ("s3:*" covers "s3:GetObject");
#     NotAction / NotResource / NotPrincipal are not evaluated.
#   - It checks the policy text only. It can't know whether the principal's own
#     IAM policy grants access, so it flags every Allow-only identity policy, the
#     safe default given the lab's result.
#   - When the Allow's principal is "*", it can't know which execution role the
#     agent uses, so any principal on the Deny is accepted.
#
# USAGE:
#   opa eval -i policy.json -d origin_identity_policy.rego "data.lab.origin_identity_policy.deny"
#   opa test scripts/opa        (runs origin_identity_policy_test.rego)
#   python scripts/opa/check_origin_identity_policy.py   (fetches a live bucket policy)

import rego.v1

subject_key := "aws:originidentity/subject"

issuer_key := "aws:originidentity/issuer"

negated_ops := {"stringnotlike", "stringnotequals"}

as_list(v) := v if is_array(v)

as_list(v) := [v] if not is_array(v)

actions(stmt) := as_list(stmt.Action)

resources(stmt) := as_list(stmt.Resource)

principals(stmt) := {"*"} if stmt.Principal == "*"

principals(stmt) := {p | some p in as_list(stmt.Principal.AWS)} if is_object(stmt.Principal)

sid(stmt) := object.get(stmt, "Sid", "<no Sid>")

# Condition keys are case-insensitive in IAM, so compare lowercased.
values_any(stmt, key) := {v |
	some _, block in object.get(stmt, "Condition", {})
	some k, val in block
	lower(k) == key
	some v in as_list(val)
}

values_negated(stmt, key) := {v |
	some op, block in object.get(stmt, "Condition", {})
	lower(op) in negated_ops
	some k, val in block
	lower(k) == key
	some v in as_list(val)
}

identity_allows contains stmt if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	count(values_any(stmt, subject_key)) > 0
}

principal_covered(deny_stmt, allow_stmt) if "*" in principals(allow_stmt)

principal_covered(deny_stmt, allow_stmt) if "*" in principals(deny_stmt)

principal_covered(deny_stmt, allow_stmt) if {
	count(principals(allow_stmt)) > 0
	every p in principals(allow_stmt) {
		p in principals(deny_stmt)
	}
}

scope_covered(deny_stmt, allow_stmt) if {
	every a in actions(allow_stmt) {
		some d in actions(deny_stmt)
		glob.match(lower(d), [], lower(a))
	}
	every r in resources(allow_stmt) {
		some d in resources(deny_stmt)
		glob.match(d, [], r)
	}
}

covering_denies(allow_stmt, key) := {d |
	some d in input.Statement
	d.Effect == "Deny"
	count(values_negated(d, key)) > 0
	principal_covered(d, allow_stmt)
	scope_covered(d, allow_stmt)
}

deny contains msg if {
	some a in identity_allows
	count(covering_denies(a, subject_key)) == 0
	msg := sprintf(
		"HIGH: Statement %q allows access by agent identity, but no Deny blocks the same principal when the identity is missing or wrong. The principal's own IAM permissions and its plain role credentials still get in. Add a Deny with StringNotLike on aws:OriginIdentity/Subject.",
		[sid(a)],
	)
}

deny contains msg if {
	some a in identity_allows
	denies := covering_denies(a, subject_key)
	count(denies) > 0
	matching := {d | some d in denies; values_negated(d, subject_key) == values_any(a, subject_key)}
	count(matching) == 0
	msg := sprintf(
		"MEDIUM: Statement %q allows identity %v, but the covering Deny names a different identity pattern, so the two don't describe the same agent.",
		[sid(a), values_any(a, subject_key)],
	)
}

deny contains msg if {
	some a in identity_allows
	count(values_any(a, issuer_key)) == 0
	msg := sprintf(
		"MEDIUM: Statement %q matches aws:OriginIdentity/Subject without aws:OriginIdentity/Issuer. An identifier is unique only within its provider, so match both.",
		[sid(a)],
	)
}

deny contains msg if {
	some a in identity_allows
	count(covering_denies(a, issuer_key)) == 0
	msg := sprintf(
		"MEDIUM: No Deny blocks the principal of %q when the identity comes from a different provider. Add a Deny with StringNotEquals on aws:OriginIdentity/Issuer.",
		[sid(a)],
	)
}
