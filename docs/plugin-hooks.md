# 插件切面与切点：控制台编辑、插件开放、污点存储

本文记录 2026-12-18 落地的三块能力，以及它们之间的边界。

## 1. 污点存储开放给插件（底座 `TaintBridge` SPI）

`weaver-girl-api` 的 `TaintBridge` 新增 `TaintStore` 接口：它就是一个“每线程 scope 栈”的契约
（`openScope/closeScope/hasScope/currentScopeId/tag/isTainted/hasAnyMark/lookup/clear/capture/
restore/collectLabels`）。`TaintBridge` 的每一个公开入口（`Taint` 的全部方法、注入 JDK 的 advice
调用的 `propagate*`、跨线程 `capture/restore`、`TaintSummaries`）都经 `TaintBridge.store()` 路由到
装上去的后端，默认后端是底座自己的内存栈。

- 插件注册：`PluginContext.registerTaintStore(store)`（底座 `DefaultPluginContext` 实现，
  进程内**单所有者**，第二个插件再注册会被拒并记 WARN）。卸载时 `installStore(null)` 还原默认。
- 底层 `TaintStore` 若在别的包实现 `lookup` 需要造切片，用 `TaintBridge.range(start,end,source)`
  工厂（`Range` 构造器是包内可见）。
- 产品的 `open-iast-store` / `taint-persistence` 仍是产品层的独立存储；两者不冲突：SPI 换的是
  **底座执行路径**的存储，产品存储记录的是产品自己的执行子图。

**验证**：`core/src/test/.../TaintStoreSpiTest`（2 条：全部调用走安装的 store、卸载后还原）；
底座 `TaintBridgeClassesTest` 通过（新增的 `TaintBridge$TaintStore`、`TaintBridge$1` 已进
bootstrap 清单）。

## 2. 切点在 console 上可视化编辑

console新增 `hook_rule` 表（Flyway `V4__hook_rule.sql`）与两组 API：

| 角色 | 接口 |
|---|---|
| 控制台用户（JWT，MEMBER 可写 / VIEWER 只读） | `GET/POST /api/v1/projects/{projectId}/hooks`，`PUT/DELETE .../{id}` |
| Agent（agent key bearer） | `GET /api/v1/agent/hooks`，带 `If-None-Match` 时返回 `304` |

规则字段：`kind`（CLASS/METHOD/FIELD/CATCH）、`pointcut`（**底座原样表达式**，
`execution(* com.example.Database.findUser(..))` 这类）、`adviceMode`（底座 `AdviceMode` 名或
产品标签 `iast-source`/`iast-sink`/`iast-sanitizer`）、`attributes`（JSON：`sinkKind`/
`severity`/`label`/`tag`/`positions`）、`enabled`、`version`（每次保存自增，同步信号）。
删除是墓碑（`enabled=false` + version+1），agent 会撤下。

console 侧编辑器只是把表达式当字符串存取，**不解析语法**；解析与织入全在底座的
`PointcutParser` / 注册表。

## 3. Agent 启动拉取 + 定时同步 + 热更新

产品 `core` 新增 `hooks/`：`ConsoleHookClient`（HTTP 拉取 + 极小 JSON 解析）、`ConsoleHookSync`
（按 id/version 比对：新增注册、变更先撤旧再注册、消失撤下）、`HookRule`。接入
`OpenIastPlugin.registerInterceptors`（registry 交接后首次拉取，再按 `hookSyncPeriodMs` 定时）。
配置键（demo 的 `weaver-demo.yml` 已留空位，`run-demo.sh` 可用 `CONSOLE_URL`/`CONSOLE_AGENT_KEY`
注入）：

```yaml
consoleUrl: ""            # 例如 http://console:8080
consoleAgentKey: ""       # agent 的 bearer key
hookSyncPeriodMs: 30000   # 0 = 只启动时拉一次
# 以下两键不写 = 数万台机器现在跑的那个 30s 固定周期，行为逐字节不变：
hookSyncBackoffMaxMs: 300000  # 失败时指数退避的上限；默认 = hookSyncPeriodMs（即不退避）
hookSyncJitterRatio: 0.1      # 0..1，最多在延迟上再加这个比例的随机量；默认 0，只加不减
```

**连接复用**：`ConsoleHookClient` **不自建连接池**——JDK 的 `HttpURLConnection` 自带按 host 的
keep-alive 池，正常路径（200/304）本来就复用同一个 TCP（JDK 11/21 实测：3 次拉取 = 1 条 TCP）。
真正会掉连接的是**错误应答不读 body 就 disconnect**（3 次 503 = 3 条 TCP）；现在失败路径先把
error body 有界 drain（≤64KB）再 `disconnect()`，于是失败也复用连接（3 次 503 = 1 条 TCP）。
单测 `ConsoleHookConnectionTest` 用手写 HTTP/1.1 服务器数 `accept()` 断言这一点——JDK 自带的
`com.sun.net.httpserver` 在 JDK 19+ 不解析它写出的 keep-alive，用它数连接会得出相反的结论。

**退避与抖动**：定时器从 `scheduleWithFixedDelay` 换成自链式调度（`tick()` 里
`scheduler.schedule(tick, delay)`），`delay` 由 `HookPullPacing` 给出：连续失败 n 次延迟翻倍至
`hookSyncBackoffMaxMs`，任何一次成功的拉取（200 或 304）立即回到 `hookSyncPeriodMs`；
`hookSyncJitterRatio > 0` 时每个 tick 额外加 `delay × ratio × draw(0..1)` 的随机量（只加不减，
所以周期本身永不被缩短），让数万台机器不会在同一秒打 console。观测口径：`consecutiveErrors()` /
`lastDelayMs()` / `pacing()` 暴露实际武装的延迟；`hookSyncPeriodMs <= 0` 时 `hookPacingOf` 返回
null，仍然只做启动时那一次拉取。

**日志口径**：启动那一次拉取记一行 `console hooks: first pull …`；之后的 tick **只在真的改变了
什么时**记一行 `console hooks: pull applied …`，304 的 tick 一行都不记（数万台机器上一个 tick
一行会把真正应用了编辑的那一行埋掉）。「304」与「应用了 0 条但版本很旧」是两种完全不同的
状态，所以 304 走的是另一个句子（`… 304, unchanged at version N`），不再共用
`applied 0 change(s)` 的写法。

**实测（真实 console + 真实 agent，一条命令，2027-01-01）**：见
[`guides/2027-01-01-hooks-hot-reload-e2e.md`](guides/2027-01-01-hooks-hot-reload-e2e.md)，
脚本 `scripts/ci/console-e2e-hooks.sh`。它覆盖：启动拉取 → 启用规则后下一个 tick 注册 →
新切点产出 finding 并入库 → 304 短路（不重复注册）→ 禁用后撤下、finding 停止 → 删除（墓碑）
后不再回来 → console 侧计数不丢不溢写。更早的一条手工记录（2026-12-18，日志格式已改）：
撤下后 `/search` 仍报 SQL 是**底座 JDBC 插件**的汇（与 console 规则无关），这是预期的两条
独立检测路径。

**失败策略**：console 不可达 → tick 记 error 计数、保留已装规则、按退避（见上）重试；JSON 畸形 →
整份拒绝（不应用半份）；pointcut 解析失败或未知 adviceMode → 该条规则跳过并记录
`lastRejection`，其余照常应用。
