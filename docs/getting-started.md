# Getting started

## Prerequisites

- JDK 8 or newer (the product targets Java 8 bytecode, like the base).
- Maven 3.6+.
- The Weaver-Girl artifacts, resolved from JitPack as
  `com.github.weaver-girl.weaver-girl:*:v1.2.0` (the root pom's defaults). A base installed
  locally from source (`./mvnw install` in the Weaver-Girl checkout) uses the
  `io.github.cc11001100:*` coordinates instead; pass
  `-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0` and the build then
  resolves those from the local repository (`mvn -o` works).

## Build

```bash
mvn clean package
```

This produces:

```
agent/target/open-iast-agent-0.1.0.jar          # the core plugin (drop into plugins/)
collector/target/open-iast-collector-0.1.0.jar  # the exporter    (drop into plugins/)
triage/target/open-iast-triage-0.1.0.jar        # the optional decision layer
```

## Deploy into an application

1. Put the Weaver-Girl agent and the capability jars you need next to it, plus the product jars:

   ```
   plugins/
     weaver-girl-plugin-servlet.jar        # opens the request taint scope, captures parameters
     weaver-girl-plugin-jdbc.jar           # SQL sink
     weaver-girl-runtime-taint.jar         # JDK string/StringBuilder/process propagation
     weaver-girl-runtime-json-events.jar   # optional: JSON event log
     open-iast-agent.jar                   # this product: rules + grading
     open-iast-collector.jar               # this product: JSONL exporter
   ```

2. Launch with the base agent, `taint=true` (string propagation) and the plugin directory:

   ```bash
   java -javaagent:weaver-girl-agent.jar=plugins=/path/to/plugins,taint=true \
        -jar your-app.jar
   ```

3. Point the product at a rule pack (optional — without one it still grades the base's SQL
   and command sinks). The repository ships a ready-made pack for real Spring MVC applications,
   [`config/default-rules.yml`](../config/default-rules.yml) — it adds an `xss` sink on Spring's
   body writer and `ssrf` sinks on `RestTemplate`, with an `HtmlUtils.htmlEscape` sanitiser.
   Point `rulesPath` at it, or at a custom pack of your own:

   ```bash
   java -javaagent:weaver-girl-agent.jar=plugins=/path/to/plugins,taint=true \
        -Dweavergirl.plugin.open-iast.rulesPath=/path/to/config/default-rules.yml \
        -jar your-app.jar
   ```

   What it covers and what it deliberately leaves to a custom pack is in
   [Rules § Default pack vs custom pack](rules.md#default-pack-vs-custom-pack).

4. Findings land in `open-iast-findings.jsonl` (one JSON object per line), or override:

   ```bash
   -Dweavergirl.plugin.open-iast-collector.findingFile=/var/log/iast.jsonl
   ```

## Run the demo (no external app needed)

The `modules/` module is a deliberately vulnerable servlet application (embedded Jetty + H2)
with one sink of each kind. `run-demo.sh` builds the product, stages the base capability jars
and the product jars into `target/iast-plugins/`, and launches the demo under the base agent.

```bash
./run-demo.sh                 # http://127.0.0.1:18080
PORT=18099 ./run-demo.sh      # different port
```

`run-demo.sh` can use a base built from source: set `WEAVER_ROOT` to a weaver-girl checkout
and it uses that checkout's `weaver-girl-agent/target`. There is no default path — without
`WEAVER_ROOT` it resolves the agent and the capability jars from Maven at the coordinates in
the root pom, so a fresh clone runs with nothing else set up.

The same fixture exists in a Spring MVC shape (`run-spring-demo.sh`, port 18081); it runs the
fixture's own pack by default, and `RULES_PATH` swaps in the shipped default pack. The shipped
pack's own end-to-end check does that and asserts both the fires and the silences:

```bash
RULES_PATH=config/default-rules.yml ./run-spring-demo.sh
./scripts/ci/default-rules-smoke.sh
```

Then:

```bash
curl "http://127.0.0.1:18080/greet?name=<script>alert(1)</script>"     # XSS

curl "http://127.0.0.1:18080/search?q=1' UNION SELECT * FROM users"    # SQL injection
curl "http://127.0.0.1:18080/exec?cmd=whoami"                          # command injection
curl "http://127.0.0.1:18080/order?id=7"                               # IDOR (un-sanitised id)
curl "http://127.0.0.1:18080/file?name=../../../../etc/passwd"         # path traversal
curl "http://127.0.0.1:18080/redirect?to=https://evil.example"         # open redirect
curl "http://127.0.0.1:18080/ssrf?url=http://169.254.169.254/"         # SSRF
cat target/open-iast-findings.jsonl
```

Each request produces one finding with the source label, the sink, the argument and the slice
of the argument that is tainted, the application call site, and the trace/span ids.

## Reading a finding

```json
{
  "ruleId": "sql-injection",
  "severity": "CRITICAL",
  "sink": "sql",
  "source": "http.parameter:q",
  "argument": "SELECT id, name FROM users WHERE name = '1' UNION SELECT * FROM users'",
  "start": 41,
  "end": 69,
  "className": "com.github.cc11001100.weavergirl.plugins.jdbc.JdbcPlugin$1",
  "methodName": "before",
  "line": 73,
  "traceId": "...",
  "spanId": "...",
  "timestamp": 1795891828876
}
```

- `source` names where the attacker data entered (`http.parameter:q`, `http.header:x`,
  `http.cookie:sid`, `http.uri`, a product source label).
- `argument` is the value that reached the sink; `start`/`end` mark the tainted slice inside it.
- `className`/`methodName`/`line` are the **application** frame that reached the sink. Frames
  belonging to the JDK, the container and the Weaver-Girl base's own plugins are skipped, so
  for SQL the location is the method that built the statement
  (`Database.findUser:37`), not the JDBC plugin's internal advice.

## Switches

| Key | Default | Effect |
| --- | --- | --- |
| `plugins.open-iast.enabled` | `true` | load the product's rules |
| `plugins.open-iast.rulesPath` | — | the YAML rule pack |
| `plugins.open-iast-collector.findingExportEnabled` | `true` | export findings at all |
| `plugins.open-iast-collector.findingFile` | `open-iast-findings.jsonl` | the JSONL output path (offline mode) |
| `plugins.open-iast-collector.findingUrl` | — | the console's ingest URL (`…/api/v1/agent/ingest`); when set, the JSONL file is not written |
| `plugins.open-iast-collector.findingToken` | — | the agent key the console issued; required with `findingUrl` |
| `plugins.open-iast-collector.spoolFile` | `open-iast-spool.jsonl` | where buffered findings survive a restart while the console is unreachable |
| `plugins.open-iast-collector.hostName` | the JVM's host name | the agent's self-description, shown on the console's agents page |
| `plugins.open-iast-collector.appName` | the launched jar's name | the application the agent belongs to (feeds the console's asset model) |
| `plugins.open-iast-collector.appVersion` | — | the application's version |
| `plugins.open-iast-collector.serviceName` | `appName` | the deployable inside the application |
| `plugins.open-iast-collector.projectKey` | — | the project an unbound agent claims on its first call |
| `taint` (launch) | `false` | **must be true** for String/StringBuilder/process propagation |

Reporting to a console: create a project and an agent in the console, then launch with

```bash
-Dweavergirl.plugin.open-iast-collector.findingUrl=https://console.example/api/v1/agent/ingest \
-Dweavergirl.plugin.open-iast-collector.findingToken=oiak_... \
-Dweavergirl.plugin.open-iast-collector.projectKey=payments \
-Dweavergirl.plugin.open-iast-collector.appName=payments-api \
-Dweavergirl.plugin.open-iast-collector.serviceName=payments-core
```

The collector is the agent half of the reporting channel. Its contract with the console:

- **The request thread only appends.** One daemon thread POSTs batches of at most 500 findings
  (the console's `max-batch-size`) from a bounded buffer, so a slow or unreachable console never
  adds latency to an application request.
- **Every POST carries the agent's identity block** (`hostName`, `appName`, `appVersion`,
  `productVersion`, `projectKey`, `serviceName`). The console writes it onto the agent row — a
  deployed agent shows what it is, not just what the operator typed when registering it.
- **A 2xx is the console's promise.** Anything else re-queues the batch at the head for the next
  tick; nothing accepted is lost to a console restart.
- **The buffer is bounded** at 10 000 findings / 32 MB. Past the bound the oldest are dropped and
  counted; the next successful POST reports the count, and the console adds it to the agent's
  `dropped_total` — so both ends of the link agree on what was lost.
- **A restart mid-outage loses nothing.** Whatever the console refused is spilled to `spoolFile`
  at shutdown and reloaded into the buffer at the next start, then delivered as normal batches.
- **A quiet agent stays ONLINE.** Beyond findings the collector sends `GET …/agent/ping` every
  20 s, so an application with no traffic does not look dead on the console.


All the `plugins.open-iast.*` keys can also be written as `-Dweavergirl.plugin.open-iast.*` or
under `plugins:` in the YAML config (see the base's `yaml-config-reference.md`).
