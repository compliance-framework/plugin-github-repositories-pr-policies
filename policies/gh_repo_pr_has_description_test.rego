package compliance_framework.pr_has_description_test

import data.compliance_framework.pr_has_description as policy
import rego.v1

test_described_passes if {
	count(policy.violation) == 0 with input as {"pull_requests": [{"description": "Fixes the login"}]}
}

test_empty_fails if {
	count(policy.violation) == 1 with input as {"pull_requests": [{"description": ""}]}
}
