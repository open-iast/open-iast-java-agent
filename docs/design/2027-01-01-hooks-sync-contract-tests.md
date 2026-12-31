# hooks 同步器与客户端的单测契约（T3）

`ConsoleHookSync` 与 `ConsoleHookClient` 的契约此前只有解析级用例（3 个）。本文件记录补齐后的
测试矩阵、以及这轮写测试暴露出的三个真实缺陷。测试代码本身就是契约，这里只讲读法。

入口：`core/src/test/java/com/github/java/sec/openiast/core/hooks/`

| 文件 | 用例 | 覆盖的契约 |
| --- | --- | --- |
| `ConsoleHookSyncTest` | 20 | apply 语义、304、失败、`withdrawAll`、定时器、并发 |
| `ConsoleHookClientTest` | 7 | 真实 loopback HTTP：请求头、状态码、畸形/超大响应 |

验收命令（连跑两轮意义上等价，实测连跑 3 轮 EXIT=0）：

```
mvn -o -q test -pl core -Dtest='*Hook*Test' \
  -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0
```

当前读数：`ConsoleHookSyncTest` 20 passed，`ConsoleHookClientTest` 7 passed，`core` 全量
118 passed / 0 failed。

## 一、apply 的语义（`ConsoleHookSyncTest`）

| 用例 | 断言的事实 |
| --- | --- |
| `aNewRuleIsRegisteredAndAVersionBumpReRegistersIt` | 新规则注册一次；同版本再拉不重复注册（`registrations` 仍为 1）；版本递增时**先撤后注**，registry 里只留新 pointcut，`registrations=2`、`unregistrations=1` |
| `aRuleTheConsoleNoLongerSendsIsWithdrawn` | 控制台不再下发的规则被 `unregister`，幸存的是仍在下发的那条 |
| `aDisabledRuleIsStillSentButNotApplied` | 控制台的删除是墓碑（`enabled=false` 仍在列表里），必须按 flag 撤下，否则删规则等于钩子还活着 |
| `anUnknownAdviceIsReportedAndLeavesTheLastGoodHookInPlace` | 未知 `adviceMode` → `skippedUnknownAdvice++`、`rejectedParses` 不动、**已生效的旧钩子保留**（`active=2`），`lastRejection` 写明 reason |
| `anUnparsablePointcutIsSkippedAndCounted` | 非法 pointcut → `rejectedParses++`，上一条好定义不被垃圾拆掉 |
| `aPartialAnswerAppliesTheGoodRulesAndRefusesOnlyTheBadOnes` | 一条好一条坏：好的照常装、坏的只计拒绝；控制台的 `version` 照常采纳 |
| `aRefusalIsNotRepeatedOnTheNextGoodPull` | 拒绝是**每次应答**的属性，下一轮干净应答不得再带旧的 `lastRejection` |

`PointcutParser` 对 `execution(* ((` 抛 `IllegalArgumentException`，应用层的 catch 把它归到
`parseRejects` 并写 `lastRejection`；两种失败（未知 advice / 非法 pointcut）用两个独立计数器，
是因为它们的修复动作不同：一个是 agent 缺能力，一个是控制台写错了表达式。

## 二、304 与失败（`ConsoleHookSyncTest`）

| 用例 | 断言的事实 |
| --- | --- |
| `a304AppliesNothingAndKeepsTheState` | 304 → `PullOutcome.notModified=true`、`changes=0`、`active` 不变、`unregistrations=0`、持有的 etag 与 version 原地不动 |
| `theFirstPullCarriesNoIfNoneMatchHeader` | 冷启动传给 client 的 knownTag 是 `null`（不发 `If-None-Match`），首答之后才持有 `hooks-v1` |
| `aFailedPullRaisesAndLeavesTheAppliedRulesInPlace` | 非 2xx 抛 `IOException` 且消息原样透出；已装规则数和 `appliedRules()` 都不变，etag 不动 |

304 与「applied 0 changes」必须是两句话：前者是安静的，后者是「答了新版本但没动东西」，
在数万台机群排查丢规则时这两句会把结论带向相反方向。

## 三、`withdrawAll` 与规则包的边界（`ConsoleHookSyncTest`）

`withdrawAllEmptiesTheConsoleRulesAndLeavesTheRulePackAlone`：先放一个 `rule-pack-sql` 定义
（模拟规则包），再装两条控制台规则，`withdrawAll()` 之后 registry 里只剩 `rule-pack-sql`；
随后同一应答再拉一次，`changes=2` —— `withdrawAll` 同时清了 `applied` 映射，所以下次拉取是
重新注册而不是「我以为我还持有」。

## 四、定时器（`ConsoleHookSyncTest`）

| 用例 | 断言的事实 |
| --- | --- |
| `theTimerPullsOnItsPeriodAndReportsOnlyRealChanges` | 40ms 周期下确实多次 pull，但 `onTouched` 只收到 1 次（只有真变的 pull 才上报），`registrations` 仍为 1 |
| `a304TickIsSilentButAFailedTickIsCounted` | 304 tick 不进 `onTouched`；失败的 tick 使 `errors()=1` 且**不终止定时器**、已装钩子保留 |
| `stopStopsTheTimerAndStartingAgainResumesIt` | `stop()` 后 pull 计数冻结、`open-iast-hook-sync` 线程退出（异步等待，避免 shutdown 的时序假阳性）；再次 `start` 能恢复 |
| `aZeroPeriodMeansNoTimerAtAll` | 周期 0 = 只做启动那次 pull，不建线程 |
| `stopLetsATickInFlightFinishSoTheCallersWithdrawSeesIt` | `stop()` 返回时在飞的 tick 已把规则装完（`errors()=0`、`appliedRules()=1`），随后的 `withdrawAll()` 能把它撤掉 |
| `aPullAndTheTimerCannotRunAtTheSameTime` | 4 个线程同时 `syncNow()`，`ScriptedSource` 记录的在飞峰值必须是 1 —— 两次 apply 并发同一应答会重复注册，或让撤与注交错 |

## 五、HTTP 线协议（`ConsoleHookClientTest`）

用 JDK `com.sun.net.httpserver.HttpServer` 绑 **127.0.0.1:0**（不离开本机、端口随机），让请求头
真的上线而不只是对 mock 断言。测试 key 是字面常量 `test-agent-key-not-a-credential`，只断言
存在、不打印内容。

| 用例 | 断言的事实 |
| --- | --- |
| `theRequestCarriesTheBearerAndHitsTheHooksRoute` | `GET /api/v1/agent/hooks`、`Authorization: Bearer <key>`、冷启动无 `If-None-Match`、`etag()` = `hooks-v3` |
| `aKnownVersionIsSentAsIfNoneMatchAndATrailingSlashIsIgnored` | 持有版本时发 `If-None-Match: hooks-v2`；`baseUrl` 末尾斜杠不会拼出 `//` |
| `a304IsNullAndNotAFailure` | 304 → `null`，不是异常 |
| `aNon2xxAnswerIsAnIOException` | 401/403/429/500/503 → `IOException("console answered HTTP <status>")` |
| `aMalformedAnswerIsRefusedRatherThanHalfApplied` | 空体、非 JSON、缺 `rules`、`rules` 非数组 → 整份拒绝 |
| `anAnswerTooBigToBeACutPointListIsRefused` | chunked 写到 `MAX_ANSWER_BYTES + 8KB` → 拒绝，消息含 `exceeds` |
| `anAnswerRightAtTheLimitIsStillRead` | 恰好不超过上限的合法应答**照常读取**（上限是天花板，不是建议值） |

`MAX_ANSWER_BYTES = 4MiB`：切点列表是 KB 级，这个量级要么是控制台坏了，要么是被喂了一个网页；
整份读进内存会把一次坏应答变成 agent 侧 OOM。

## 六、这轮写测试暴露出的三个真实缺陷（已修）

1. **`lastRejection` 会跨轮沿用**：一次拒绝之后，后续干净应答仍会把旧拒绝写进日志行，
   运维读到「applied 1 change(s); last refusal: X」而 X 早已不在下发。修法：`apply()` 入口清空，
   拒绝是每次应答的属性。变异验证：删掉那行 → `aRefusalIsNotRepeatedOnTheNextGoodPull` 报
   `expected: <null> but was: <rule-1: unknown adviceMode iast-no-such-advice>`。
2. **`syncNow()` 无互斥**：定时器首个 tick 与启动那次 pull 可以重叠，两次 apply 并发同一应答会
   重复注册，撤与注交错会让调用方以为钩子已撤而实际还在。修法：`syncNow()` 以 `this` 同步。
   变异验证：去掉锁 → 并发用例报 `expected: <1> but was: <4>`（4 个 pull 真的同时在飞）。
3. **`stop()` 不等在飞的 tick**：`OpenIastPlugin.close()` 的顺序是 `stop()` 然后 `withdrawAll()`，
   而此时一个已开始的 pull 被 `shutdownNow()` 打断，它正要装的规则既没进 `applied` 也没入库，
   `withdrawAll()` 就撤不掉一个已经注册的钩子。修法：`shutdown()` + `awaitTermination(5s)`，
   5s 内没停才 `shutdownNow()`；并且 `stop()` 不持有 pull 的锁，否则会和 tick 互相等。
   变异验证：把 `shutdown()`/`awaitTermination` 换回 `shutdownNow()` →
   `stopLetsATickInFlightFinishSoTheCallersWithdrawSeesIt` 报
   `its rule landed before stop() returned ==> expected: <1> but was: <0>`。

三者都不大，但都属于「单测层看不见、只在生产时序里发生」的那类；补齐用例是这次任务的主要价值。

## 七、为可测性做的两处生产代码改动

- `ConsoleHookSync.Source`：把「答案从哪来」抽成接口（`fetch(knownTag)`，`IOException`，null 即 304），
  生产用 `ConsoleHookClient` 的原构造器（内部 `client::fetch` 适配），测试用脚本化 source。
  这样 503/超时/畸形答案这些「控制台只在坏天气才给的」应答可以在进程内构造，不必等真故障。
- `ConsoleHookClient.MAX_ANSWER_BYTES`：包内可见常量，测试可据此构造出一个 8KB 超限流。

## 八、尚未覆盖的部分

- 真实控制台在**慢网络**下的 connect/read 超时（3s/5s）行为：本机 loopback 无法制造有意义的
  延迟，超时路径只在 `console-e2e-offline.sh`（T6）里通过「停控制台」间接验证。
- 连接复用与指数退避：属 T4，本轮刻意不做，避免把降载改动混进契约测试。
