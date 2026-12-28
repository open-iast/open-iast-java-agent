## Summary

<!-- What changes, and why. Link the issue this closes. -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] Rule / source / sink coverage (`config/*.yml`)
- [ ] New source or sink interceptor (`sensor: true`)
- [ ] Propagation, store or trace behaviour
- [ ] Collector / export / console ingest
- [ ] Triage / decision layer
- [ ] Documentation, demo, scripts or CI

## How it was verified

<!-- Commands run, tests added, and the real-attach path exercised. "It should work" is not a verification. -->

- [ ] `mvn clean install` passes locally (all modules, all tests)
- [ ] `./scripts/ci/demo-smoke.sh` passes when detection behaviour changed
- [ ] Added or updated tests for the change (JUnit 5; `PluginTestHarness` for woven behaviour)
- [ ] If a finding's shape changed: the emitted record still carries `ruleId`/`severity`/`sink`/`source`
- [ ] If a doc's claimed number changed: the command that produces it is in the PR

## Boundaries

- [ ] No ByteBuddy / `AgentBuilder` / own `ClassFileTransformer`; the engine is Weaver-Girl's
- [ ] Only `weaver-girl-api` (`provided`); nothing depends on `weaver-girl-core`
- [ ] Findings reach the collector through `TaintBridge`'s `SinkObserver`, not the event publisher
- [ ] Each plugin jar stays self-contained; woven bytecode calls only `Taint`
- [ ] New detection capability is expressed as a rule where the rule model allows it

## Compatibility

- [ ] Java 8 target preserved (`<release>8</release>`; no `var`, no `Set.of()`, no text blocks)
- [ ] `docs/` and `CHANGELOG.md` updated for user-visible changes
- [ ] No author's machine paths, internal addresses or private repository links in the change
      (`./scripts/audit/public-release-audit.sh` reports none in the working tree)

## Notes for reviewers

<!-- Anything that needs a second look: class-loader boundaries, hot reload, concurrency, retention limits. -->
