# Rules

A rule pack is a YAML file named on `plugins.open-iast.rulesPath`. Rules are data, not
interceptor code: the core plugin reads them and maps each to the interceptor the Weaver-Girl
base understands.

## The two layers

This product is built in two layers, and the rule kinds follow them:

1. **Taint propagation engine** (bottom) — carries untrusted data from where it enters to where
   it is used. Two halves:
   - the **base's JDK-string engine** (`taint=true` in the base): `concat`, `substring`,
     `trim`/`replace`/`join`, `StringBuilder` edits, `char[]`/`byte[]` round trips, thread
     hand-off — precise, slice-level, and reused as-is;
   - the product's **method-level `propagator` rules**: a mapper, serializer, `Map.put`, DTO
     copy — application code the JDK engine cannot see into. A propagator says "slot A flows to
     slot B".
2. **Vulnerability detection** (top) — `source`, `sink`, `sanitiser`, tags and value checkers,
   all reading the propagation layer's result.

Get the propagation layer right first; the detection rules are cheap once taint actually
follows the data.

## Sections

```yaml
sources:      # where attacker data enters, beyond the servlet envelope
sinks:        # dangerous calls the product should check
sanitizers:   # functions whose output can be trusted again
grader:       # how to grade the base's own sinks (SQL, command execution)
```

A malformed entry is skipped and reported in the plugin log; one bad rule does not stop the
pack from loading.

## Default pack vs custom pack

The plugin ships one rule pack: [`config/default-rules.yml`](../config/default-rules.yml). When
`plugins.open-iast.rulesPath` names no file — or names one that cannot be read — the plugin logs
a warning and runs on the built-in catalogue alone, which is the base's SQL and command-execution
sinks plus their grading. The shipped pack adds what the built-in catalogue cannot express today:
the two framework families below. A *custom* pack is a different file that the application names;
it is merged over the built-in catalogue, not replacing it.

### What the default pack covers

| family | rule shape | why this call site | what keeps it silent |
| --- | --- | --- | --- |
| `xss` | `AbstractMessageConverterMethodProcessor#writeWithMessageConverters` (plain `sinks:` entry) | the single body writer behind every `@ResponseBody` and `ResponseEntity` in Spring MVC; the value written is `P0` | `SinkChecker`'s markup check (`hasMarkupInTaint`) plus the pack's own `html-encoded` sanitiser (`HtmlUtils.htmlEscape`), so an encoded response is not reported |
| `ssrf` | the ten String-URL `RestTemplate` methods (`getForObject`, `getForEntity`, `postForObject`, `postForEntity`, `put`, `delete`, `headForHeaders`, `optionsForAllow`, `exchange`, `execute`), each with the URL as `P0` | the outbound HTTP client nearly every Spring service calls; whichever verb the call uses, an attacker-chosen URL is the vulnerability | `SinkChecker.hasAttackerHost`: the URL's host must be inside a tainted slice, so a route that composes the URL against a constant host stays silent |

Both families are **plain `sinks:` rules** — neither `sensor: true` nor `callSite: true`. That is
not stylistic: the base's sensor and call-site emit paths bypass the product's value-level
`SinkChecker` and tag table, so a sensor-form pack would report every encoded response and every
whitelisted URL. The interceptor form (`SinkInterceptor`, an after-the-call check) is the one that
can consult those checks. A custom pack that needs "check the argument before the body runs"
semantics still uses `sensor: true` — it just cannot also have the value-level checks.

It ships no `grader:` block on purpose: the base's SQL and command-execution sinks are graded by
the built-in catalogue already, and re-grading them here would mean two places to change.

### Known boundaries (what it deliberately does not cover)

- **`path-traversal` / `file-write`** — a rule for the JDK's own path constructors fires on
  benign names like `hello.txt`, and the `hasTraversalInTaint` check (`file-write` only) is not
  enough to make the rule useful without the application's real file entry point. A custom pack
  names the entry point it actually has.
- **`redirect`** — the target of every `sendRedirect` that an application builds from a request
  value is attacker data; routes that validate it first are the exception, and they are the
  application's to name (as a sanitiser) in a custom pack.
- **`template`** — an output-encoding propagation family, not a single sink; the base's SQL and
  command sinks already cover evaluation. A rule for a template engine's render call fires on any
  request string.
- **Sources beyond the request envelope** (JSON binders, decoders) and **application-specific
  sinks** are custom-pack territory by definition: the pack cannot know the application's classes.

### Verifying the pack against a real Spring MVC app

`scripts/ci/default-rules-smoke.sh` launches the Spring fixture with
`RULES_PATH=config/default-rules.yml` and asserts the pack end to end: twelve interceptors
register with no malformed entry, `/orders/direct` reports `xss` from the framework writer,
`/orders/fetch` reports `ssrf` from `RestTemplate`, the three safe neighbours
(`/orders/direct-safe`, `/orders/fetch-safe`, `/orders/safe`) and `/orders/ping` stay silent, and
the base's SQL sink still fires on `/orders/search`. Run it after editing the pack.

To try the pack against the fixture by hand:

```bash
RULES_PATH=config/default-rules.yml ./run-spring-demo.sh
```

## Sources

The base already captures the request envelope (parameters, headers, cookies, URI/path/query).
A source rule covers what it does not: a request body a framework decoded, a JSON binder, a
decoder.

```yaml
sources:
  - id: json-body
    className: com.example.web.JsonBodyReader      # or classPattern: "com\\.example\\..*"
    methodName: read                                # or methodPattern: "read.*" or methods: [a, b]
    shape: RETURN                                   # or ARGUMENT (default)
    label: http.body.json                           # the taint label written on the value
    severity: HIGH
```

- `shape: ARGUMENT` tags every String argument (and Strings inside arrays/collections).
- `shape: RETURN` tags the method's return value after it runs.
- `label` defaults to `source:<id>`.

### Which classes (`classMatcher` shapes)

The class half of any rule — source, sink, sanitiser, propagator, IDOR, authorizer — can be
declared five ways, all mapped onto the base's own `ClassMatcher` (no interceptor code in this
repository selects a framework class):

| Key | Selects | Needs the loaded class |
| --- | --- | --- |
| `className` | that exact class | no (name) |
| `classPattern` | classes whose full name matches the regex | no (name) |
| `superClass` | classes that **extend** the named class (`HttpServlet` → app servlets) | yes (reflective) |
| `interfaceClass` | classes that **implement** the named interface | yes (reflective) |
| `classAnnotation` | classes carrying the named annotation (`@RestController`) | yes (reflective) |

The method half is `methodName` (literal), `methodPattern` (regex), or `methods` (several literal
names, each registered as its own pointcut — `methods: [service, doFilter]`). Precedence within
the class half is most-specific first: `superClass`, `interfaceClass`, `classAnnotation`,
`className`, `classPattern`.

`superClass` / `interfaceClass` / `classAnnotation` need the loaded `Class`, so the base decides
them reflectively. On the class-definition path (a class loaded *after* the agent is up) it reads
the class-file header for the first two, and defers an annotation match to the install-time
retransform — either way the class is woven, not silently skipped. A rule can therefore name
`javax.servlet.http.HttpServlet` or `org.springframework.web.bind.annotation.RestController`
without the product shipping a servlet/Spring interceptor.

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

- `sensor: true` weaves the check through the base's **sensor registry**
  (`PluginContext.registerSinkSensor`): `Taint.sink` runs inside the named method's own body,
  before it runs (a writer that flushes, a client that connects, a template that evaluates).
  The product ships no `ClassFileTransformer` for this any more. A sensor checks only parameter
  positions, since a receiver or return value is not available before the call runs.
- `callSite: true` weaves the check into the **callers** of a callee this product cannot touch
  (a `Runtime.exec`, a library's `connect`, a `InitialDirContext.lookup`):
  `PluginContext.registerCallSiteSensor`. Do not combine with `sensor` on the same rule.
- `block: true` turns either declaration into a RASP decision: a hit is reported, then the call
  is refused (zero value or `TaintBlockedException`, chosen by `plugins.open-iast.blockThrows`).

All three flags are verified working on the current base (2026-12-10): a `callSite` rule reports
from the caller with no `VerifyError`, and a sensor declared on an already-loaded class is woven
when it is registered. The base gaps that used to block them are recorded — with their fix and
re-verification — in [`weaver-girl-requirements.md`](weaver-girl-requirements.md).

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

### Tag rules (`tags` / `untags`)

Taken from DongTai's `TAINT_TAG_CHECKS`: a sink fires only when the value carries every
**required** tag and none of the **exempt** tags. A raw request value is implicitly
`untrusted` (the base's taint is that signal); a sanitiser adds an encoding tag, and an
encoding in the sink's `untags` set exempts the value.

```yaml
sinks:
  - id: xss
    ...
    tags: [untrusted]
    untags: [html-encoded, xss-encoded, url-encoded]
```

A rule that declares no `tags`/`untags` uses the built-in table for its `sinkKind` (see
`VulnTagTable.defaults()` and the sink table above). Override it only to narrow or widen a
specific rule.

## Propagators

Application code the base's JDK engine does not see into — a mapper, a serializer, a
`Map.put`, a DTO copy — needs a rule to say where taint flows:

```yaml
propagators:
  - id: user-mapper
    className: com.example.UserMapper
    methodName: toDisplayName
    positions: [P0]     # the source: argument 0
    targets: [R]        # the destination: the return value
```

`positions` are the source slots (read before the call); `targets` are where taint is written
(after it):

| Target | Meaning |
| --- | --- |
| `R` | the return value (a mapper returns a new object) |
| `O` | the receiver — copied wholesale (an entity the method fills in) |
| `P<n>` | a container argument (`Map`/`Collection`/array) — taint copied onto its values |

A propagator with no `positions` copies the taint of every tainted argument. A source that is
itself a container contributes its tainted elements.

## IDOR (and authorizers)

IDOR is a missing-check model, not a taint flow: an object id from the request is normal in any
app; the bug is acting on it without proving ownership. Two rule kinds:

```yaml
authorizers:
  - id: ownership-check
    className: com.example.OwnershipGuard
    methodName: checkOwner          # calling this says "the caller may act" for this request

idor:
  - id: order-access
    className: com.example.OrderDao
    methodName: findById
    positions: [P0]                 # the argument carrying the object id
```

An `idor` rule fires only when the id argument is a request value (`http.parameter:*`) **and**
no authorizer ran earlier in the request. `/order` (no check) reports; `/order-checked` (calls
`checkOwner` first) does not. A server-side app that checks ownership inline, not via a named
authorizer, will not be seen — name its authorizer methods in the rule pack to close that gap.

## Sanitisers

```yaml
sanitizers:
  - id: html-escape
    className: com.example.web.Encoder
    methodName: escapeHtml
    tag: html-encoded        # optional; omit for a plain untaint
```

- With `tag:`, the interceptor **stamps** that encoding on the sanitiser's return value. The
  value stays tainted, so a SQL sink still sees it — but the XSS sink, whose `untags` include
  `html-encoded`, exempts it. This is the "safe for one sink, dangerous for another" behaviour
  a plain untaint cannot express.
- Without `tag:`, the interceptor **clears** the return value's taint (the base's behaviour):
  every downstream sink sees a clean value.

**The tag is stamped on the object the sanitiser returns, not on its input or a fragment of
it.** A route that encodes one piece and then concatenates has produced a fresh string that
carries the source but not the proof of encoding: the sink sees taint and fires. Encode the
finished text as the last step (`escape("hello, " + name + "!")`), which is the shape the demo's
`/safe-greet` and the Spring fixture's `/safe-greet` both use — the fixture's `OrdersControllerTest`
pins it so a refactor cannot silently reintroduce the fragment shape.

### Statement checkers (`sinkKind`)

Some sink kinds also run a value-level check on top of taint and tags (`SinkChecker`), the
product's copy of DongTai's `SinkSourceChecker`:

| sinkKind | extra check |
| --- | --- |
| `path-traversal`, `file-write` | the tainted slice reaches the end of the path (attacker controls the suffix) |
| `ssrf` | the URL's host is inside a tainted slice (attacker picks where to connect) |
| `redirect` | the target is an absolute or scheme-relative URL (`http://`, `//`) |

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
