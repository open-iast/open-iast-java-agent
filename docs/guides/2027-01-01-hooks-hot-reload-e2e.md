# 切点拉取与热更新：端到端实测（2027-01-01）

这份文档对应 `docs/guides/2027-01-01-agent-console-link-inventory.md` 台账里"切点拉取 / 热更新"
两行。台账把这两行标成"只测了单测解析、端到端未测 / 定时器未测"；本文件的脚本把它们补成
"真实 console + 真实 agent、一条命令、逐条断言"。

脚本：`scripts/ci/console-e2e-hooks.sh`（退出码 0 才通过；全部断言与取证写进
`target/console-e2e-hooks/assertions.txt`）。

## 一、跑起来

前置只要三样，脚本自己起、自己清（`KEEP_PG=1` 可留下数据库看现场）：

1. 本机 `docker`（脚本起一个 `postgres:16-alpine`，`--network host`，随机回环端口）；
2. console 已构建：`~/github/open-iast/open-iast-console/backend/target/open-iast-console.jar`
   （路径可用 `CONSOLE_ROOT` 覆盖）；
3. 本仓库的离线构件可用（脚本只在缺 jar 时才 `mvn -o package`）。

```bash
bash scripts/ci/console-e2e-hooks.sh
```

```bash
KEEP_PG=1 bash scripts/ci/console-e2e-hooks.sh     # 跑完留下数据库
PG_PORT=15432 CONSOLE_PORT=18081 DEMO_PORT=18099 bash scripts/ci/console-e2e-hooks.sh   # 固定端口
```

脚本内的端口 0 一律取空闲回环端口；console 只绑 `127.0.0.1`，脚本先断言监听地址再往下走
（`ss -ltn` 里出现非回环地址即失败）。agent key 落在 `target/console-e2e-hooks/agent-key`
（mode 600），日志只打长度与前缀。

## 二、脚本断言了什么

| # | 断言 | 怎么判 |
|---|---|---|
| 1 | 启动拉取**走的是网络**，不是"读不到就当没变" | 日志必须出现 `console hooks: first pull applied 0 change(s), 0 rule(s) active at version <草稿版本>`；且没有 `console hooks: first pull failed` |
| 2 | `enabled=false` 的草稿**不下发**，该切点不生效 | 草稿期反复打 `/search`，console 里 `sink='custom-hook-probe'` 的行数必须为 0 |
| 3 | 在 console 里**启用**后，agent 在下一个 tick 内注册，且新切点产出 finding 并入库 console | 日志出现 `Registered interceptor: open-iast-console-hook-<id>`（等待 ≤60s，周期 5s）；随后 console 出现 `custom-hook-probe` 行；再打一次，`seen_count` 必须前进（说明走的是正常上报路径，不是一次性写库） |
| 4 | **304 短路**：带当前版本拉取返回 304 且 body 为空；带旧版本仍返回 200；多个 tick 过去**只注册过一次** | 脚本自己发 `GET /api/v1/agent/hooks` 带 `If-None-Match: hooks-v<N>`，断言 `304/0 bytes` 与 `200/>0 bytes`；并 `grep -c` 注册日志必须为 1 |
| 5 | 再**禁用**，定时期间内撤下，finding 不再产生 | 日志出现 `Unregistered interceptor: …` 且 `pull applied 1 change(s), 0 rule(s) active at version <N>`；之后连打 `/search`，该 sink 的 `行数/seen` 必须不变 |
| 6 | **删除**（墓碑）后不会被后续 tick 重新注册；当前版本照旧 304 | 删除后注册计数仍为 1；`hooks-v<墓碑版本>` 再拉仍 304 |
| 7 | console 侧流水线计数与 agent 自述一致，且没有丢、没有溢写 | `agent.ingested_total > 0`、`agent.dropped_total = 0`、spool 文件为空、demo 日志无 `console answered HTTP`/`failed to post` |

第 3 条用的 sink kind 是 `custom-hook-probe`：规则包与底座都没有这个 sink，所以
"console 里出现这个 kind 的行"只可能来自 console 下发的切点，不可能被本地规则包蒙对。

## 三、实测读数（2027-01-01，本机）

一次通过的运行在 `target/console-e2e-hooks/assertions.txt` 里有完整记录，关键读数：

```text
startup pull : console hooks: first pull applied 0 change(s), 0 rule(s) active at version 1
enable       : Registered interceptor: open-iast-console-hook-1        (6s 后, 周期 5s)
             : console hooks: pull applied 1 change(s), 1 rule(s) active at version 2
finding      : custom-hook-probe | MEDIUM | custom-hook-probe | /search
             : com.example.openiast.demo.Database | line 42，1s 后入库；再打一次 seen_count 1 -> 2
304          : If-None-Match hooks-v2 -> HTTP 304 (0 bytes); hooks-v1 -> HTTP 200 (473 bytes)
               agent 侧这段时间**一行都不打**：304 不记流水，所以整段只有 4 行 pull 日志
disable      : Unregistered interceptor: open-iast-console-hook-1      (6s 后)
             : console hooks: pull applied 1 change(s), 0 rule(s) active at version 3
delete       : 注册计数仍为 1，hooks-v4 仍 304（此时那行是 pull applied 0 change(s)）
counters     : agent.ingested_total=15，dropped_total=0，spool 空
```

（`target/console-e2e-hooks/assertions.txt` 是每次运行的权威记录；上面是首次全过的读数。）

这条 run 里 `finding` 的 `class/line` 落在 `Database.findUser` 的 `42` 行——**call-site 归属
到了应用类**，不是 JDBC 内部帧；`rule_id` 却是 `custom-hook-probe` 而不是 console 规则里
`attributes.ruleId` 的值，见第四节第 1 条。

## 四、顺带查出来的协议事实（第 4 条本轮已修）

1. **`attributes.ruleId` / `attributes.severity` 不是上报口径。** finding 写出的 `rule_id`
   与 `severity` 来自 collector 的 sink-kind 表（`CollectorPlugin.DEFAULT_GRADES`）：命中
   就按表定级（`file-write` → `file-write/MEDIUM`，`redirect` → `open-redirect/MEDIUM`），
   未命中就 `rule_id = sinkKind`、`severity = MEDIUM`。本次用的 `custom-hook-probe` 就落在
   "未命中"这一支，所以 attributes 里写的 `severity: LOW` 不会出现在 console 里。
   `ConsoleRuleFactory` 确实读了这两个属性，但它们只进 `Rule` 对象、不影响写出的 finding。
   ——这是规则作者容易踩的坑，等 T3/T5 定口径。
2. **首次拉取一定 200。** `ConsoleHookSync.syncNow()` 首次调用时 `etag` 为 null，客户端不
   发 `If-None-Match`，所以每次 agent 冷启动都付一次 200。304 只省后续 tick。
3. **console 的项目版本是"每行 version 的最大值"，不是项目计数器。** 同一项目里两条规则
   各自被编辑到同一个版本号时，最大值不动 → ETag 不变 → agent 拿到 304，**后一条编辑不会
   下发**。本次脚本在编辑前先做了一次"关掉 → 再打开"把版本抬到独有值，才让
   "改点切"这一步可重复通过；这条限制要进 T5 的容量/一致性结论。
4. **304 的 tick 原来是"看得见也认不出"的。** 早先每次 tick 无论结果都记一行
   `console hooks: applied 0 change(s), 0 rule(s) active at version N`，而 304 时 `N` 是
   agent 手里的旧版本——这和"拉到了新版本但一条都没应用"是同一个句子，真出问题时那一行
   会把人往错方向带。现在 304 单独记 `… 304, unchanged at version N` 且**定时 tick 的 304
   一行都不记**（数万台机器上一个 tick 一行是纯噪声）。本轮的脚本正是被这个歧义卡了一轮：
   注册明明发生了（`Registered interceptor` 与 `ZeroHitWatch` 都在），却因为上面那行旧句子
   判成"没有版本 2 的拉取日志"。改法是 `ConsoleHookSync.syncNow()` 返回
   `PullOutcome`，日志由调用方按"是否真的动了"决定。

## 五、这条链路上**还没**实测的部分

属于后续任务，别把本文当成"全通"：

- console 不可达期间 agent 的行为（保留既有切点、下个 tick 重试、findings 进 spool）→ 已在
  [2027-01-01-console-outage-recovery-e2e.md](2027-01-01-console-outage-recovery-e2e.md) 实测；
- 数万台规模下的拉取 RPS、console 侧缓存（目前**没有 Redis/Caffeine**，只有
  `AgentAuthService.KEY_CACHE_MS=5s` 的进程内 `ConcurrentHashMap`，hooks 端点每次都要
  `hookService.sync()` 走库）→ T5；
- 客户端退避/jitter（现在失败只 `errors++`，下个 tick 立刻重试，周期固定）→ T4；
- `apply()` 的拒绝分支（未知 `adviceMode`、pointcut 解析失败、`withdrawAll` 不动规则包）
  只有代码没有测试 → T3 的单测矩阵；
- 首次拉取没有 ETag 就一定有 200（第四节第 2 条）：本轮没改，也没测它的规模代价，归 T4/T5。
