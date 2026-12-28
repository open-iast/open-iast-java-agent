# Security policy

open-iast-java-agent attaches to JVMs and inspects application traffic, so a flaw in it can
expose the very data it is meant to help protect. Security reports are taken seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest `0.0.x` release | ✅ |
| Older releases | ❌ |

`main` is the development line; a fix is delivered in a new release, not in a branch.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through GitHub:

<https://github.com/open-iast/open-iast-java-agent/security/advisories/new>

Please include:

- affected version(s) and the JDK used,
- the deploy mode (`-javaagent` at startup) and how the plugins are staged,
- the framework being instrumented, if the issue depends on it,
- a minimal reproduction: the route or call that triggers it, and what the agent logged.
  Redact credentials, customer payloads and hostnames.

You will get an acknowledgement, and a fix or a decision (with rationale) is published as a
GitHub security advisory.

## What is in scope

- the agent, collector, triage and store modules in this repository;
- the rule packs under `config/` and the source/sink catalogue;
- the console ingest API as implemented in this repository (batching, auth, de-duplication,
  and what a finding record carries).

**Out of scope here:** the interception engine, the plugin loader and the taint engine belong
to the Weaver-Girl base (<https://github.com/weaver-girl/weaver-girl/security/advisories/new>).
Report engine-level flaws there. If you are unsure which half a issue is in, report here and
it will be routed.

## Secrets and the CI pipeline

This repository is public and contains no credentials. The Feishu notification bot's webhook
URL and signing secret live only in GitHub Actions secrets (`FEISHU_WEBHOOK_URL`,
`FEISHU_WEBHOOK_SECRET`). The workflow runs on `pull_request` (not `pull_request_target`) with
`permissions: contents: read`, so a fork pull request cannot reach the secrets; the notification
step detects the unset values and skips instead of failing. Never paste a real webhook, token or
key into an issue, a pull request or a committed file — placeholders only.

## Threat model notes

An agent that instruments application traffic is itself a trust boundary. Contributions that
affect any of the following should say so in the pull request:

- what data a finding record retains (request values are the product's job; unbounded retention
  is not),
- any path that writes outside the configured output files,
- any network destination the collector sends to,
- behaviour under a security manager or a restricted class loader.
