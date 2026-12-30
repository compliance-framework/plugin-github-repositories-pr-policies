package compliance_framework.pr_review_coverage_test

import data.compliance_framework.pr_review_coverage as policy
import future.keywords.every
import future.keywords.if

loc_exempt_input := {"pull_requests": [{
	"number": 1,
	"title": "Tiny fix",
	"additions": 20,
	"deletions": 10,
	"changed_files": 5,
	"reviews": [],
}]}

adequate_review_input := {"pull_requests": [{
	"number": 2,
	"title": "Moderate update",
	"additions": 100,
	"deletions": 0,
	"changed_files": 3,
	"reviews": [{"threads": [
		{"comments": [{"path": "file1.go"}]},
		{"comments": [{"path": "file2.go"}]},
	]}],
}]}

insufficient_review_input := {"pull_requests": [{
	"number": 3,
	"title": "Large refactor",
	"additions": 120,
	"deletions": 40,
	"changed_files": 6,
	"reviews": [{"threads": [{"comments": [{"path": "only.go"}]}]}],
}]}

test_loc_threshold_passes if {
	violations := policy.violation with input as loc_exempt_input
	count(violations) == 0
}

test_sufficient_coverage_passes if {
	violations := policy.violation with input as adequate_review_input
	count(violations) == 0
}

test_insufficient_coverage_fails if {
	violations := policy.violation with input as insufficient_review_input
	count(violations) == 1
}

review(login, state, day) := {
	"user": {"login": login},
	"state": state,
	"submitted_at": sprintf("2026-01-%sT09:00:00Z", [day]),
	"threads": [],
}

large_pull_request(reviews) := {"pull_requests": [{
	"number": 4,
	"title": "Large feature",
	"additions": 300,
	"deletions": 20,
	"changed_files": 8,
	"reviews": reviews,
}]}

test_approval_without_comments_passes if {
	count(policy.violation) == 0 with input as large_pull_request([review("alice", "APPROVED", "02")])
}

test_approval_after_requested_changes_passes if {
	count(policy.violation) == 0 with input as large_pull_request([
		review("alice", "CHANGES_REQUESTED", "02"),
		review("alice", "APPROVED", "03"),
	])
}

test_comment_after_approval_passes if {
	count(policy.violation) == 0 with input as large_pull_request([
		review("alice", "APPROVED", "02"),
		review("alice", "COMMENTED", "03"),
	])
}

test_other_reviewer_requests_changes_passes if {
	count(policy.violation) == 0 with input as large_pull_request([
		review("alice", "APPROVED", "02"),
		review("bob", "CHANGES_REQUESTED", "03"),
	])
}

# GitHub gives no user for a deleted account.
test_approval_by_deleted_account_passes if {
	count(policy.violation) == 0 with input as large_pull_request([object.union(review("", "APPROVED", "02"), {"user": null})])
}

test_requested_changes_after_approval_fails if {
	count(policy.violation) == 1 with input as large_pull_request([
		review("alice", "APPROVED", "02"),
		review("alice", "CHANGES_REQUESTED", "03"),
	])
}

test_without_approval_fails if {
	every state in ["DISMISSED", "COMMENTED", "CHANGES_REQUESTED"] {
		count(policy.violation) == 1 with input as large_pull_request([review("alice", state, "02")])
	}
}
