package compliance_framework.pr_has_description

import rego.v1

title := "Open pull requests have a description"
description := "Every open pull request says what it changes and why."

violation[{"id": "pull_request_without_description"}] if {
	some pr in input.pull_requests
	trim_space(object.get(pr, "description", "")) == ""
}
