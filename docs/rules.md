# Rules

A rule pack is a YAML file named on `plugins.open-iast.rulesPath`. Rules are data, not
interceptor code: the core plugin reads them and maps each to the interceptor the Weaver-Girl
base understands. Without a rule pack the product still grades the base's SQL and command
sinks; a pack adds application-specific sources, sinks and sanitisers.

## Sections

```yaml
sources:      # where attacker data enters, beyond the servlet envelope
sinks:        # dangerous calls the product should check
sanitizers:   # functions whose output can be trusted again
grader:       # how to grade the base's own sinks (SQL, command execution)
```

A malformed entry is skipped and reported in the plugin log; one bad rule does not stop the
pack from loading.

## Sources

The base already captures the request envelope (parameters, headers, cookies, URI/path/query).
A source rule covers what it does not: a request body a framework decoded, a JSON binder, a
decoder.

```yaml
sources:
  - id: json-body
    className: com.example.web.JsonBodyReader      # or classPattern: "com\\.example\\..*"
    methodName: read                                # or methodPattern: "read.*"
    shape: RETURN                                   # or ARGUMENT (default)
    label: http.body.json                           # the taint label written on the value
    severity: HIGH
```

- `shape: ARGUMENT` tags every String argument (and Strings inside arrays/collections).
- `shape: RETURN` tags the method's return value after it runs.
- `label` defaults to `source:<id>`.

A propagator (a mapper that copies input to output) is a source with `shape: RETURN`; the
interceptor also copies the marks already on the arguments onto the return value.

## Sinks

```yaml
sinks:
  - id: xss
    className: com.example.web.ResponseWriter
    methodName: write
    sinkKind: xss                                   # catalogue key; see grader
    severity: HIGH
    positions: [P1]                                 # exact call slots; see below
    sensor: true                                    # check the argument before the body runs
    description: "Attacker text written to the response unchanged."
```

### Which call slot (`positions`)

A sink reads a value from one or more call slots. `positions` names them precisely, in priority
order (the first tainted one wins); the older `arguments: [n]` form still works and means the
same thing:

| Token | Slot |
| --- | --- |
| `P0`, `P1`, … | the zero-based parameter (Java parameter order) |
| `O` | the receiver object (`this`) |
| `R` | the return value (for a sink it is not meaningful; used by sources) |

- An empty position set on a sink means **every argument** — the common case for a SQL builder.
- A token that names the wrong slot (`P5` on a two-parameter method) is simply never tainted,
  so the rule does not fire there.
- The `positions: [P1, P2]` form checks the second, then the third parameter.

This is the product's equivalent of HXSecurity DongTai's `TaintPosition` (`O`/`R`/`P<n>`,
one-based there, zero-based here). See [`capability-audit.md`](capability-audit.md).

- `sensor: true` wires the pre-call check through the transformer (for writers, clients,
  template engines). Without it, the check runs after the method returns. A sensor checks only
  parameter positions, since a receiver or return value is not available before the call runs.

The sink labels the product understands out of the box (catalogue defaults):

| sinkKind | ruleId | severity |
| --- | --- | --- |
| `sql` | `sql-injection` | CRITICAL |
| `command-execution` | `command-injection` | CRITICAL |
| `xss` | `xss` | HIGH |
| `ssrf` | `ssrf` | HIGH |
| `template` | `template-injection` | HIGH |
| `ldap` | `ldap-injection` | HIGH |
| `deserialization` | `unsafe-deserialization` | CRITICAL |
| `hql` | `hql-injection` | HIGH |
| `xpath` | `xpath-injection` | HIGH |
| `xxe` | `xxe` | HIGH |
| `jndi` | `jndi-injection` | HIGH |
| `nosql` | `nosql-injection` | HIGH |
| `smtp` | `smtp-injection` | MEDIUM |
| `el` | `el-injection` | HIGH |
| `reflection` | `reflection-injection` | HIGH |
| `file-write` | `file-write` | MEDIUM |
| `redos` | `redos` | LOW |
| `path-traversal` | `path-traversal` | HIGH |
| `redirect` | `open-redirect` | MEDIUM |

A `sinks:` entry also registers itself in the catalogue, so its `ruleId`/`severity` apply to
findings it raises.

## Sanitisers

```yaml
sanitizers:
  - id: html-escape
    className: com.example.web.Encoder
    methodName: escapeHtml
```

The interceptor clears the return value's taint marks. A request whose only path to the sink
goes through the sanitiser produces no finding.

## Grader

Override the default grading for the base's own sinks:

```yaml
grader:
  sql:
    ruleId: sql-injection
    severity: CRITICAL
    description: "Attacker data concatenated into a SQL statement."
  command-execution:
    ruleId: command-injection
    severity: CRITICAL
```

## Adding a sink the base has no advice for

Two options:

1. **Declarative** — a `sinks:` rule with `sensor: true` and a method that takes the value as an
   argument. This is the common case.
2. **Code** — an application plugin calls `OpenIAST.sink(kind, value)` from its own interceptor
   (e.g. a template renderer's before-advice). The base emits the finding and the product's
   observer grades it. No extra wiring.
