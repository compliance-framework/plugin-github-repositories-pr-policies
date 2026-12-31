# Policies for use in the Github Repositories plugin

## Add a policy

You need Go, git and [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa). Everything else is fetched for you.

1. Write `policies/gh_repo_my_policy.rego`, and tests for it in `policies/gh_repo_my_policy_test.rego`. `opa test policies` runs them. Give every
   violation an id: `violation[{"id": "too_many_pull_requests"}] if { ... }`.
2. `make scenarios POLICY=gh_repo_my_policy` writes three files into `scenarios/gh_repo_my_policy/`: `pass.yaml` and `fail.yaml`, on which the
   policy has to pass and to fail, and `unreadable.yaml`, in which the plugin cannot read the data.
3. Write what each `FILL_IN` in them asks for. The scenarios of the other policies are good examples.
4. `make check POLICY=gh_repo_my_policy` runs the policy on them, and says what to do when something is not as expected. `make check`
   runs all policies.
5. Open the pull request. CI runs the same check, and fails when a scenario is missing.

`opa test` uses inputs that somebody wrote by hand. `make check` takes them from
[plugin-github-repositories](https://github.com/compliance-framework/plugin-github-repositories): it runs the plugin with the real agent
against an emulator of the GitHub API, in the state that the scenario describes. So it finds a field with a wrong name.

You need a change in the plugin's repo only when your policy reads something that the plugin does not collect yet. To try both
together, use `make check PLUGIN=../plugin-github-repositories`.

[The guide of the harness](https://github.com/compliance-framework/ccf-plugin-harness/blob/main/docs/policy-test.md) has more, such
as what to write when the data cannot be read.

### The version of the plugin

`scenarios/plugin.yaml` names the version of the plugin that the policies are checked with, a release or a full commit. To take a
new one, change it in a pull request of its own. CI then shows what that changes for the policies.

## Bundling

Policies are built into bundle to make distribution easier.

You can easily build the policies by running

```shell
make build
```

## Writing policies.

Policies are written in the [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) language.

```rego
package compliance-framework.license_agpl_v3

violation[] {
	input.settings.license.spdx_id != "AGPL-3.0"
}

title := "Repository is licenced with AGPL v3.0"
description := "Licensing your open source software is essential to clearly communicate the terms under which others can use, modify, and distribute your code. It helps protect your rights as an author, ensures compliance with legal requirements, and fosters trust and collaboration within the open source community. A well-defined license also prevents misuse and clarifies responsibilities for contributors and users."
```
