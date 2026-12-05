# Getting started

## Prerequisites

- JDK 8 or newer (the product targets Java 8 bytecode, like the base).
- Maven 3.6+.
- The Weaver-Girl artifacts. They are published to JitPack as
  `com.github.weaver-girl.weaver-girl:*`, or built locally from `~/github/weaver-girl` with
  `./mvnw install` (which installs the `io.github.cc11001100:*:1.0.0-SNAPSHOT` coordinates this
  reactor uses).

## Build

```bash
mvn clean package
```

This produces:

```
agent/target/open-iast-agent-1.0-SNAPSHOT.jar          # the core plugin (drop into plugins/)
collector/target/open-iast-collector-1.0-SNAPSHOT.jar  # the exporter    (drop into plugins/)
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
   and command sinks):

   ```bash
   java -javaagent:weaver-girl-agent.jar=plugins=/path/to/plugins,taint=true \
        -Dweavergirl.plugin.open-iast.rulesPath=/path/to/rules.yml \
        -jar your-app.jar
   ```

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

`run-demo.sh` assumes the base is built at `~/github/weaver-girl/weaver-girl`; set
`WEAVER_ROOT` to point elsewhere.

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
| `plugins.open-iast-collector.findingUrl` | — | the console's ingest URL; when set, the JSONL file is not written |
| `plugins.open-iast-collector.findingToken` | — | the agent key the console issued; required with `findingUrl` |
| `taint` (launch) | `false` | **must be true** for String/StringBuilder/process propagation |

Reporting to a console: create a project and an agent in the console, then launch with

```bash
-Dweavergirl.plugin.open-iast-collector.findingUrl=https://console.example/api/v1/agent/ingest \
-Dweavergirl.plugin.open-iast-collector.findingToken=oiak_...
```

The collector batches findings and POSTs them from a daemon thread, so a slow or unreachable
console costs the application nothing; the console answers `queued`/`rejected` per batch and
folds re-reports by fingerprint.

All the `plugins.open-iast.*` keys can also be written as `-Dweavergirl.plugin.open-iast.*` or
under `plugins:` in the YAML config (see the base's `yaml-config-reference.md`).
