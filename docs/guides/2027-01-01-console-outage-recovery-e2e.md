# Console 断线 → 恢复：一次真实的「断→恢复」端到端实测

**一句话结论：** console 停止期间 demo 照常服务、finding 一分不丢（先进内存缓冲，优雅停机时落 spool，
下次启动重放）；console 侧的切点**不会被失败的拉取撤下**，恢复后下一个 tick 重新拉取并注册生效。
两端指纹在恢复后与"纯文件"基线完全一致；每个 finding 携带的污点链路（`propagationPath`）在 spool 里、
在进入 console 的请求体里都能逐跳核对，而 console 至今不落这一字段——脚本把这三件事都做成断言，而不是
读日志推断。一条命令、七幕、一次真实运行，退出码 0。

- 脚本：`scripts/ci/console-e2e-offline.sh`（validate 命令就是它）
- 断言日志：`target/console-e2e-offline/assertions.txt`
- 本文不是"应该可以"：下面每一条读数都来自本机实跑的那一次 `target/console-e2e-offline/`。

## 一、怎么跑

```bash
bash scripts/ci/console-e2e-offline.sh            # 一次性 postgres + console + 两次 demo
KEEP_PG=1 bash scripts/ci/console-e2e-offline.sh  # 保留数据库供事后查
E2E_CHAIN_MUTATION=reorder bash scripts/ci/console-e2e-offline.sh   # 反证：本轮必须退出 1
E2E_CHAIN_MUTATION=blank bash scripts/ci/console-e2e-offline.sh     # 反证：置空链，本轮必须退出 1
```

前置：console 仓库已 `mvn package` 出 `backend/target/open-iast-console.jar`；底座 `~/github/weaver-girl/weaver-girl`
有已构建的 `weaver-girl-agent-1.2.0.jar` 与 `target/plugins`（脚本用 `WEAVER_ROOT` 指过去，因为离线模式下
JitPack 坐标取不到，`~/.m2` 里也只有 `weaver-girl-api:1.2.0`，没有 agent）。整体约 10 分钟。

console 只绑 `127.0.0.1`，脚本会断言监听地址除回环外没有别的形态（`0.0.0.0` / `*` / 局域网地址都判失败）。
agent key 写到 `target/console-e2e-offline/agent-key`（600），只打印 `len=48 prefix=oiak_…`。

## 二、七幕各断言什么

| 幕 | 做什么 | 断言（通过 = 打到哪些行） |
| --- | --- | --- |
| A | 纯文件 sink 跑 14 条固定请求序列 | 基线：`10 distinct fingerprint tuple(s)`、按规则计数落 `counts-file.txt` |
| B | 换 console sink + 一条 enabled 的 console 切点，在线 | 首拉 `first pull applied 1 change(s), 1 rule(s) active at version 1`；`Registered interceptor: open-iast-console-hook-1`；切点产物进库 `3\|7` 行/seen；console 行数稳定在 13 |
| C | **杀掉 console**（SIGTERM），demo 继续跑同一序列 | 端口关闭；demo `/` 仍 200；14 条路由**全部** 2xx/3xx；console 行数**不动**（13→13）；collector 打 `upload failed` 并重试（16 次）；切点 `registrations=1 withdrawals=0`；此刻**没有** spool 文件（数据还在内存缓冲） |
| D | demo 优雅停机（SIGTERM，靠 shutdown hook） | `WeaverGirl agent shutdown complete`；spool 20 行 = 19 `F\t` finding + 1 `D\t` 计数；spool 里**含** `custom-hook-probe`（证明断网期间切点仍在织入） |
| E | console 仍然不在，demo **重启** | `reloaded 19 findings spooled while the console was unreachable`；spool 文件被删；`console hooks: first pull failed`（定时器继续跑） |
| F | console 在**同一个库**上重启 | 下一个 tick `pull applied 1 change(s) … at version 1`（5s 内）；重新 `Registered interceptor`；切点 seen 7 → 11（断网期缓冲的那批到达了 console） |
| G | 两端比对 | distinct 指纹 file 10 = console 10；rule id 集合相等；逐规则计数相等；**指纹元组集合完全相同**；污点链路：wire 字段并集含 `propagationPath`、wire 与本地 flowFile 逐条对账、console 侧确实没有该字段（见第四节·六）；agent 侧零丢失：spool 的 `D` 计数与 wire 每批的 `dropped` 都是 0（`dropped_total` 总量另报，console 自己的 flush 失败只记 `note`）；`ingested_total` 为正 |

实测读数（那一次）：

```
act A: 19 finding line(s), 10 distinct fingerprint tuple(s)
act B: console rows settled at 13; custom-hook-probe 3|7
act C: rows 13 -> 13; cut-point registrations=1 withdrawals=0
act D: spool 20 lines: 19 finding(s), 0 route(s), 1 dropped-counter line
act E: reloaded 19 findings ...; spool deleted
act F: recovery journal quiet, seen 7 -> 11
act G: distinct 10 = 10; tuples identical; chain join 51 matched / 0 missing; agent-side drops 0/0; dropped_total=0; ingested_total=55
```

## 三、这些行为由哪段代码保证（不是脚本"制造"的）

- **断线时 finding 不丢**：`CollectorRemote.flush()` 失败把整批 `addFirst` 塞回队头再抛
  （`collector/.../CollectorRemote.java:141-176`），`CollectorPlugin` 每 1s 重试
  （`CollectorPlugin.java:163-188` 的 `scheduleWithFixedDelay(..., 1, 1, SECONDS)`）。
- **落 spool**：`CollectorPlugin.destroy()`（`:798-825`）先 `flusher.shutdownNow()` + 等 5s，
  再 `flushRemote()`，最后 `remote.spill()`；`spill()` 每行 `D\t`/`F\t`/`R\t`
  （`CollectorRemote.java:303-339`），原子 rename 写，空缓冲时直接 return 不建文件。
- **重放**：`CollectorRemote.reload()`（`:345-396`）启动时读回、按行恢复、`deleteIfExists(spool)`，
  并在 **stderr** 打 `reloaded N findings spooled while the console was unreachable`。
- **优雅停机才会 spool**：底座 `WeaverGirlAgent.installShutdownHook`（`:428-450`）在 JVM 退出时
  逐 plugin `destroy()`。所以脚本必须 `kill -TERM`（SIGKILL 不触发 shutdown hook）。
- **失败拉取不撤切点**：`ConsoleHookSync.tick()` 的 `catch (Throwable failed)` 只 `errors++`，
  随后照常 `schedule(...)`；`withdrawAll()` **只在** `OpenIastPlugin.destroy()`（`:727-733`）调用。
  因此停机期间 `Unregistered interceptor` 计数恒为 0。
- **恢复后重拉生效**：重启的进程 `etag`/`version` 从未成功更新过，下一次 `syncNow()` 是 200
  （不是 304），`apply()` 命中"同 id 版本变化"分支 → 重新注册。

## 四、断网期间 agent 日志是**安静**的（这是记录项，不是缺陷）

`ConsoleHookSync.tick()` 的失败分支不打任何 `console hooks:` 行（只有启动时那一条
`first pull failed (...)` 由 `OpenIastPlugin` 打）。也就是说，console 宕机期间运维**看不到**
"切点拉取正在失败"的连续日志，能看见的只有 collector 的 `upload failed` 行。
这是为了让万台机器不刷屏的有意取舍，但意味着排障时不能靠 agent 日志判断 hooks 是否在重试。

## 四·五、"恢复了"这件事，日志不是唯一证据

act F 的三条日志（`Self-designed weave engine installed (22 …)` → `Registered interceptor:
open-iast-console-hook-1` → `console hooks: pull applied 1 change(s) …`）是恢复的**叙述**，不是
恢复的**判据**。实跑里出现过两种日志形态，两者都对应"切点确实恢复且生效"：

| 形态 | 日志 | 说明 |
| --- | --- | --- |
| 完整 | 三条全有，同一 tick、同一 `[open-iast-hook-sync]` 线程，顺序固定 | 最常见（见下面的实测摘录） |
| 只余 1 条 | 只有 `weave engine installed (22 …)`，`Registered`/`pull` 两条缺失 | 少见；**同一轮里**切点在恢复后被打中、console 的 `seen_count` 前进（7 → 13），即恢复本身成功 |

第二种形态不是脚本等待不够：`Registered interceptor` 打在同一次 `apply()` 的
`registry.register(...)` 返回之后、`pull applied` 紧接其后；三条行同 tick、同线程、相邻。
断言因此接受两类证据：叙述路径（日志三条）**或** 旁证（自织入行 + console 侧计数器为恢复后的
请求前进）。后者是端到端最硬的那一个——只有切点真的回到注册表并织进 `Database.findUser`，
console 的 `seen_count` 才会动。

实测摘录（run10，三条齐全）：

```
[open-iast-hook-sync] … Self-designed weave engine installed (22 interceptor definitions)
[open-iast-hook-sync] … Registered interceptor: open-iast-console-hook-1
[open-iast-hook-sync] … console hooks: pull applied 1 change(s), 1 rule(s) active at version 1
```

脚本对"缺失"的判定也记在 `assertions.txt` 里（`act F: recovery journal — pull-line=… registered-line=…
reinstall-line=…`），因此下一次出现第二种形态时，断言日志本身就带着形态，不必回头翻 agent 日志。
本轮仍未定位"同一 tick 的相邻两行缺席"的根因（已排除：注册被 SecurityPolicy 拒、`initialize()`
失败、reload hook 抛异常、`registerAll` 批量路径、自织入跳过、等待时间不足），把它记为底座日志侧
的已知未知（见第五节最后一条）。

## 四·六、链路（污点传播路径）怎么被判据化

断网这一侧，链路跟着 finding 走，不另立文件：spool 的 `F` 行里就有 `propagationPath` 与
`traceId`/`spanId`，所以"链有没有保住"等同于"spool 行里有没有这两个东西"。act D 的断言直接数 spool 行：

- `ok the spool carries the chain: N of M spooled finding(s) have a propagation path`
- `ok K spooled finding(s) carry traceId/spanId, so the spooled chain is joinable`

恢复这一侧不能靠日志，只能看**线上真实字节**。脚本因此在 agent 与 console 之间插了一个回环反向代理
（witness，脚本 `start_witness()`）：agent 说话的 `CONSOLE_PORT` 由 witness 占着，console JVM 改绑
`CONSOLE_DIRECT_PORT`；witness 把每个 ingest POST 的 body 原样追加进 `console-route.jsonl`（一行一批），
再转发给 console。hook 拉取的 GET（含 ETag / 304）也走它，所以 act B / F 的拉取断言不受影响。

act G 读这个 journal，四条判据：

1. **链到过 console 门口**：`frame field union` 里必须出现 `propagationPath`，且
   `frames with propagationPath` ≥ 1。
2. **链是引擎算的，不是常量**（双向对账，`chain-join.txt`）：
   - wire → flow：每个带链的帧必须能复现 flowFile 写过的条目。flowFile 有该 traceId 时按
     `(traceId, sink, path)` 对；该 traceId 在 flowFile 里没有（`StoreEngine.report()` 拿不到当前 span
     时那一行没有 `traceId`，这条路径是设计内的），按 `(sink, path)` 对无 id 的行。
   - flow → wire：不能一概要求"flowFile 写了就必上 wire"，因为 flow 与 finding 是**两条独立出口**：
     flow 由 `StoreEngine.report()` 在 servlet 线程按 trace 落盘，finding 由 `CollectorPlugin.emit()`
     按 `trace:<id>` 去重后发出。同一个引擎、两条出口，trace 被 journal 而 finding 从未发出是实测存在的
     （一轮 run 里 warm-up 阶段有一条 sql 条目写进了 flow 文件却零帧上线）。所以反向对账按缺席的**原因**分三类：
     - `missing`：该条目所属的 trace **确实上了 wire**，但这一条不在。只有链被弄坏才会这样，**必须为 0**。
     - `unsent`：该条目所属的 trace **从没上过 wire**——是"另一条出口没说话"，不是链丢了。逐条列出并计数，**不判红**。
     - `unpaired`：flowFile 写了但没 traceId、也没有帧按 `(sink, path)` 配对上的行，天生无法归属。列出并计数，**不判红**。
   - 因此 act G 的硬断言是 `matched≥1`、`mismatched=0`、`missing=0`；`unsent` / `unpaired` 只计数并逐条列出，
     避免把"两条出口不对称"误判成"链没保住"。
3. **console 一个字段都没留**：`finding` 表的列名里没有 flow/path/chain 一类的列，`payload` 里也搜不到
   `propagationPath`。这既是"console 目前不存链路"的事实记录，也是护栏：哪天台面真的开始存了，这一条
   会红，提醒人回来改文档而不是让两份副本悄悄漂移。
4. 断言日志原样落到 `assertions.txt`：`chain-join.txt` 的 summary 行与逐条 `UNRECORDED` / `DISAGREE` /
   `MISSING` / `UNSENT` / `UNPAIRED` 明细都会 tee 进去，所以一次失败不需要重跑就能看出是哪条对不上。

**反证（断言本身要能被打破）**：`E2E_CHAIN_MUTATION=blank|reorder` 让 witness 把每个 finding 的链路
改坏——`blank` 置空，`reorder` 把**每一跳替换成固定的 `MUTATED` 占位**（不是反转跳序：真实链里
`KEEP -> CONCAT -> KEEP` 这类回文很常见，反转后与原串相同，会让内容比较误判为 MATCH）——并且
**记录与转发都改**，所以"同一个东西在两端都坏"，而本地 flowFile 里仍是引擎的原件。此时必须失败：

| 开关 | 预期红在哪 | 为什么一定红 |
| --- | --- | --- |
| `blank` | `no wire chain reproduces a flow entry`（`withChain=0`）、`mismatched` 之外还叠加 `missing=26` | 非空链一条都没有，曾上过 wire 的 trace 的条目全部转为 `missing` |
| `reorder` | `N wire chain(s) contradict the flow file`（`mismatched=26`）与 `missing=26` | 占位跳名与任何合法 path 都不相等，内容比较必红；同 trace 的条目随之全部转为 `missing` |

反证是否真的能红，已用一轮真实产物离线复核（同一份 `wire-findings.jsonl` + `flows.jsonl`，
三种输入分别跑同一份 join 逻辑）：

| 输入 | withChain | matched | mismatched | missing | unsent | unpaired | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 原件 | 54 | 50 | 0 | 0 | 1 | 0 | 三条硬断言全过 |
| `blank` | 0 | 0 | 0 | 26 | 1 | 24 | `matched≥1` 与 `missing=0` 同时红 |
| `reorder` | 54 | 0 | 26 | 26 | 1 | 24 | `mismatched=0` 与 `missing=0` 同时红 |

上面的离线复核用的是第 4 轮产物；之后连跑两轮完整 e2e，原件（无 mutation）在真实运行里同样三条断言全过：

```
summary: withChain=55 matched=51 mismatched=0 unrecorded=4 flowEntries=51 missing=0 unsent=0 unpaired=0
[e2e-offline] ok   the wire reproduces the flow file: 51 of 55 chained frame(s) found a counterpart there
[e2e-offline] ok   no wire chain contradicts the flow file; 4 frame(s) are hits the file never journalled
[e2e-offline] ok   no flow entry went missing on a trace that reached the console: 51 entr(ies) accounted for
[e2e-offline] all assertions passed
```

而真跑 `E2E_CHAIN_MUTATION=reorder` 的那一轮以 `EXIT=1` 收尾，红在正好这三条（`matched=0` 让第一条红、
`mismatched=25` 让第二条红、`missing=25` 让第三条红），其余断言（指纹、切点、spool、console 不存链）
仍是绿的——即破坏只打在链路上，没有把整轮跑挂成噪音：

```
summary: withChain=55 matched=0 mismatched=25 unrecorded=30 flowEntries=51 missing=25 unsent=0 unpaired=26
[e2e-offline] FAIL: no wire chain reproduces a flow entry: ...
[e2e-offline] FAIL: 25 wire chain(s) contradict the flow file — the chain on the wire is not the engine's
[e2e-offline] FAIL: 25 of 51 flow entr(ies) belong to traces that ARE on the wire yet their chain is not; ...
[e2e-offline] FAILED with 3 assertion(s)
```

`E2E_CHAIN_MUTATION=blank` 的那一轮同样 `EXIT=1`，红在两条（链全空 → `withChain=0` 让"能复现"这条红；
同 trace 的条目全部转为 `missing` 让其红），`mismatched` 为 0 是合理的——一个空串也不会"与原链冲突"：

```
summary: withChain=0 matched=0 mismatched=0 unrecorded=0 flowEntries=51 missing=25 unsent=0 unpaired=26
[e2e-offline] FAIL: no wire chain reproduces a flow entry: withChain=0 matched=0 ...
[e2e-offline] FAIL: 25 of 51 flow entr(ies) belong to traces that ARE on the wire yet their chain is not; ...
[e2e-offline] FAILED with 2 assertion(s)
```

如果只改转发不改 journal，一条比较逻辑写错（比如只 grep 字段名）就会两头都"看起来对"从而静默通过——
这就是 mutation 必须打到 journal 的原因。开关被拉起时 act G 会额外 record 一行
`E2E_CHAIN_MUTATION=reorder rewrote chains in N captured batch(es)`，所以一次失败运行自身就说明
"这是被故意打断的"，不会和真实回归混淆。

## 五、已知边界

- **spool 是"优雅停机"的产物**：SIGKILL / OOM / 断电不触发 shutdown hook，那条路径的数据会丢。
  本脚本只覆盖 SIGTERM 这条正常运维路径。
- **重启前的 buffer 上限**：`MAX_PENDING_FINDINGS=10_000` / `MAX_PENDING_BYTES=32MB`
  （`CollectorRemote.java:44-60`），超出的会进 `dropped`（恢复后计入 `dropped_total`）。
  本脚本的断网窗口很短，没触到上限，因此 `dropped_total=0` 不代表任何时长都 0。
- **`dropped_total` 不是 agent 专属的一列**：agent 自己超限时加它（`CollectorRemote.java:98`、
  `:205`），console 侧 ingest 失败时 `IngestWriter.recordDropped` 也加同一列。只看 DB 分不出
  两边。脚本因此把总量的两侧分别判：agent 侧看 spool 的 `D\t<n>` 与 wire 上每批的 `dropped`
  字段（两者都必须 0 才 `ok`），console 侧失败只在总量上留 `note`。一次 `2027-01-02` 的实测
  撞上过这种形态：`dropped_total=1` 而 wire 上每批都是 `dropped=0`、spool `D` 行也是 0——丢的是 console
  在 `INSERT INTO finding` 同一事务里先写 `api` 触发的
  `api_service_id_fkey`（`Key (service_id)=(1) is not present in table "service"`），事务随后以
  `25P02 current transaction is aborted` 整体失败，`LocalIngestTransport` 报
  `flush of batch ... failed; 1 findings dropped` 并让 `recordDropped` 记了这一笔。console 侧
  `AssetHierarchy.upsertApi` 对 api 插入失败只 `log.debug` 后 `findId` 回退，但失败已在同一
  事务里发生，同批 finding 一起回滚——这是 console 自己的缺陷，**不在本仓库**，本轮只把它从
  agent 的丢单里分开并写在这里。
- **一次实测里见过一次启动期崩溃**：某轮 demo 在 `-javaagent` premain 阶段以
  `ClassCircularityError`（`weaver-girl-plugin-loader-N` 的 UncaughtExceptionHandler）崩掉，
  JVM 直接 abort，与脚本无关（脚本只是报"demo exited early"）。后续连续 5 轮未复现，
  根因在底座插件并行加载期间，**未定位**，需要单独立项跟。
- **未覆盖**：console 侧的 Redis/Caffeine 缓存与万台规模（T5）、退避/jitter（T4）、
  `apply()` 拒绝分支的矩阵测试（T3）。本文只回答"断了会怎样、恢复能不能自愈"。
- **恢复后重织入窗口内请求会丢行号**：`VulnerableServlet.service` 在恢复 tick 的 retransform 期间被
  reweave，这一小段时间内进来（或恰在排队的）请求，其 `callerFrame()` 整栈无行号，finding 的 `line`
  会读成 `-1`，于是 act G 的指纹对账（tuple 含 `line`）与 file 模式基线差出一行。触发条件很窄：
  实测只在 act F 的 `hit_search` 落在 hook-sync 的 `Retransformed N newly-matching classes` 与
  `Registered interceptor` 两条日志之间时发生。脚本的应对是 act F 先 `wait_quiet`
  （journal 静默 3s 才打 `/search`）；改成这样之后，file 与 console 的指纹恢复一致（见第四节·三末的
  实跑读数）。这是**出现条件已定位、产生该窗口的字节码
  路径在底座里尚未定位**的问题，不是断言的问题，故不在本脚本里做 tolerance，而是让它继续红——
  真红等于再次撞上窗口，届时按上面的触发条件回日志核对。
- **恢复叙述可能缺行（未定位）**：偶有一轮恢复 tick 只留下自织入那一行，`Registered`/`pull`
  两条缺席而同轮切点确实生效（见第四节·五）。已排除的假设列在那里；再出现时先看
  `assertions.txt` 里的形态行，再查底座 `DefaultInterceptorRegistry.register` 到
  `ConsoleHookSync` 回调之间是否有第三处会丢弃 INFO 的日志实现。
