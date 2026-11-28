# Demo: a vulnerable application under the IAST product

This module is not a library. It is a small servlet application with one deliberately
vulnerable endpoint per sink kind, used to prove the product end to end.

| Endpoint | Vulnerability | Sink | Detected by |
| --- | --- | --- | --- |
| `GET /search?q=...` | SQL injection | concatenated query | the base's JDBC plugin |
| `GET /greet?name=...` | reflected XSS | response writer | the product's `xss` sensor rule |
| `GET /exec?cmd=...` | command injection | process execution | the base's JDK taint advice |

`run-demo.sh` (in the repository root) stages the base capability jars and the product jars
into `target/iast-plugins/`, then launches the app with
`-javaagent:weaver-girl-agent.jar=plugins=...,taint=true`.

The rule pack is `../../config/demo-rules.yml`. Findings are appended to
`target/open-iast-findings.jsonl`.
