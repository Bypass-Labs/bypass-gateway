# AI Gateway — OPA authorization policy.
#
# This is the FIXED Rego template. It is audited and never modified by
# admin input. Role definitions are injected as a JSON data document
# (data.roles) — this eliminates Rego injection by construction.
#
# Input schema:
#   {
#     "role":     "senior_dev",
#     "tenant":   "acme",
#     "model":    "gpt-4o-mini",
#     "tool":     "db.query",
#     "tools":    ["kb.search", "db.query"],
#     "topics":   ["compensation"],
#     "scopes":   ["db:prod:read_only"],
#     "attributes": {"department": "engineering"}
#   }
#
# Data document (data.roles):
#   {
#     "junior_dev": {
#       "models_allow":  ["gpt-4o-mini"],
#       "tools_allow":   ["kb.search", "ticket.read"],
#       "tools_deny":    ["db.query", "deploy.production"],
#       "scopes_allow":  ["kb:*", "tickets:*"],
#       "scopes_deny":   ["db:prod:*", "payroll:*"],
#       "topics_deny":   ["compensation", "legal_advice"]
#     }
#   }

package aifw.authz

import rego.v1

# ---- model authorization ----

default allow_model := false

allow_model if {
	rd := data.roles[input.role]
	input.model in rd.models_allow
}

# ---- tool authorization (single tool) ----
# Returns one of: "allowed", "denied_explicit", "not_allowed"

default tool_verdict := "not_allowed"

tool_verdict := "denied_explicit" if {
	rd := data.roles[input.role]
	input.tool in rd.tools_deny
}

tool_verdict := "allowed" if {
	rd := data.roles[input.role]
	not input.tool in rd.tools_deny
	input.tool in rd.tools_allow
}

# ---- topic authorization ----

default allow_topics := true

allow_topics := false if {
	rd := data.roles[input.role]
	some t in input.topics
	t in rd.topics_deny
}

denied_topic := t if {
	rd := data.roles[input.role]
	some t in input.topics
	t in rd.topics_deny
}

# ---- scope authorization ----
# Checks whether ALL requested scopes are covered by at least one
# allow pattern AND not matched by any deny pattern.
# Pattern matching: literal match or trailing wildcard (e.g. "kb:*").

default allow_scopes := false

allow_scopes if {
	rd := data.roles[input.role]
	every s in input.scopes {
		scope_allowed(s, rd.scopes_allow)
		not scope_denied(s, rd.scopes_deny)
	}
}

scope_allowed(scope, patterns) if {
	some p in patterns
	scope_matches(scope, p)
}

scope_denied(scope, patterns) if {
	some p in patterns
	scope_matches(scope, p)
}

# Match: exact or trailing wildcard.
scope_matches(scope, pattern) if {
	pattern == scope
}

scope_matches(scope, pattern) if {
	endswith(pattern, ":*")
	prefix := trim_suffix(pattern, "*")
	startswith(scope, prefix)
}

scope_matches(scope, pattern) if {
	pattern == "*"
}

# ---- request-phase tool filter ----
# Returns the set of tools that would be allowed/stripped.

allowed_tools contains t if {
	rd := data.roles[input.role]
	some t in input.tools
	not t in rd.tools_deny
	t in rd.tools_allow
}

stripped_tools contains t if {
	some t in input.tools
	not allowed_tools[t]
}

# ---- combined authorization decision ----
# Convenience rule that checks model + topics in one call.

default allow_request := false

allow_request if {
	allow_model
	allow_topics
}

deny_reason := "model_denied" if {
	not allow_model
}

deny_reason := "topic_denied" if {
	allow_model
	not allow_topics
}
