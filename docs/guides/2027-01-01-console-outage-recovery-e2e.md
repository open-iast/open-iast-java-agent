# Console 断线 → 恢复：一次真实的「断→恢复」端到端实测

**一句话结论：** console 停止期间 demo 照常服务、finding 一分不丢（先进内存缓冲，优雅停机时落 spool，
下次启动重放）；console 侧的切点**不会被失败的拉取撤下**，恢复后下一个 tick 重新拉取并注册生效。
两端指纹在恢复后与"纯文件"基线完全一致。一条命令、七幕、27 条断言，退出码 0。

- 脚本：`scripts/ci/console-e2e-offline.sh`（validate 命令就是它）
- 断言日志：`target/console-e2e-offline/assertions.txt`
- 本文不是"应该可以"：下面每一条读数都来自本机实跑的那一次 `target/console-e2e-offline/`。

## 一、怎么跑

```bash
bash scripts/ci/console-e2e-offline.sh            # 一次性 postgres + console + 两次 demo
KEEP_PG=1 bash scripts/ci/console-e2e-offline.sh  # 保留数据库供事后查
```

前置：console 仓库已 `mvn package` 出 `backend/target/open-iast-console.jar`；底座 `~/github/weaver-girl/weaver-girl`
有已构建的 `weaver-girl-agent-1.2.0.jar` 与 `target/plugins`（脚本用 `WEAVER_ROOT` 指过去，因为离线模式下
JitPack 坐标取不到，`~/.m2` 里也只有 `weaver-girl-api:1.2.0`，没有 agent）。整体约 5–7 分钟。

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
| G | 两端比对 | distinct 指纹 file 10 = console 10；rule id 集合相等；逐规则计数相等；**指纹元组集合完全相同**；`agent.dropped_total=0`、`ingested_total=55` |

实测读数（那一次）：

```
act A: 19 finding line(s), 10 distinct fingerprint tuple(s)
act B: console rows settled at 13; custom-hook-probe 3|7
act C: rows 13 -> 13; cut-point registrations=1 withdrawals=0
act D: spool 20 lines: 19 finding(s), 0 route(s), 1 dropped-counter line
act E: reloaded 19 findings ...; spool deleted
act F: recovery pull applied in 5s, seen 7 -> 11
act G: distinct 10 = 10; tuples identical; dropped_total=0; ingested_total=55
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

## 五、已知边界

- **spool 是"优雅停机"的产物**：SIGKILL / OOM / 断电不触发 shutdown hook，那条路径的数据会丢。
  本脚本只覆盖 SIGTERM 这条正常运维路径。
- **重启前的 buffer 上限**：`MAX_PENDING_FINDINGS=10_000` / `MAX_PENDING_BYTES=32MB`
  （`CollectorRemote.java:44-60`），超出的会进 `dropped`（恢复后计入 `dropped_total`）。
  本脚本的断网窗口很短，没触到上限，因此 `dropped_total=0` 不代表任何时长都 0。
- **一次实测里见过一次启动期崩溃**：某轮 demo 在 `-javaagent` premain 阶段以
  `ClassCircularityError`（`weaver-girl-plugin-loader-N` 的 UncaughtExceptionHandler）崩掉，
  JVM 直接 abort，与脚本无关（脚本只是报"demo exited early"）。后续连续 5 轮未复现，
  根因在底座插件并行加载期间，**未定位**，需要单独立项跟。
- **未覆盖**：console 侧的 Redis/Caffeine 缓存与万台规模（T5）、退避/jitter（T4）、
  `apply()` 拒绝分支的矩阵测试（T3）。本文只回答"断了会怎样、恢复能不能自愈"。
