# Agent → Console 上报链路：契约、实测读数与三处异常定性

> 本文记录 `open-iast-java-agent` 的 collector 插件与 `open-iast-console`
> （独立仓库）之间的上报链路。所有读数取自 2026-12-29 在 127.0.0.1 隔离测试栈
> （postgres + console + `run-demo.sh` 靶场）上的实测，命令与原始输出原样摘录，
> 凭据一律不列。

## 1. 链路全貌

```
                request thread                          flusher thread (1s)
VulnerableServlet ──► TaintBridge.SinkObserver ──► CollectorPlugin.emitFrames
                                                    │ 去重键 / finding JSON
                                                    ▼
                                              CollectorRemote.add()
                                        pending deque (≤10 000 条 / 32 MB)
                                                    │ flush()
                                                    ▼
                       POST /api/v1/agent/ingest  Authorization: Bearer <agent key>
                                                    │
                                                    ▼
                          open-iast-console  IngestPipeline → IngestWriter
                          （AgentAuthService.sha256 查 agent_key_hash）
```

两条伴生通道：

- **心跳**：collector 把 `findingUrl` 去掉 `/ingest` 换成 `/ping`
  （`CollectorPlugin.java:167-173`），启动 10s 后每 20s 一次 `GET /ping`
  （`CollectorPlugin.java:746-775`）——空载 agent 也保持 ONLINE；失败静默重试。
- **路由表**：`routeCollectEnabled`（默认 true）注册 `SpringRouteCollector`
  被动 transformer（`CollectorPlugin.java:779-794`），只认 Spring 注解，随每批
  POST 的 `routes` 字段送 console 的 Assets 页。

## 2. 报文契约（agent 侧为准）

一次 POST body 顶层三个键，实抓样例（取证时的临时捕获
`target/t3-wire/captured.jsonl`，`mvn clean` 已清除，结论保留如下）：

```
path=/api/v1/agent/ingest    top keys = [agent, batchId, findings]
agent = {"hostName":"local-server-001","appName":"t3-wire","appVersion":null,
         "productVersion":"0.1.0","projectKey":null,"serviceName":"t3-wire-svc"}
finding keys（18 个）= ruleId severity sink source argument start end
         className methodName line traceId spanId entryRoute clientIp
         stackTrace timestamp
```

由此定下两条必须写进任何对接文档的事实：

1. **`serviceName` 只出现在批级 `agent` 块**（`CollectorPlugin.java:620-637`，字段在
   :634）。finding 不重复携带它；console 从批级
   `IngestPipeline.java:150` 的 `batch.agent().serviceName()` 取服务层级。
2. **`dropped` 只在过载丢最旧时才出现**（`CollectorRemote.java:215-231`，
   `dropped>0` 才追加 `"dropped":N`）；`routes` 非空才追加。
3. 一个 POST ≤ 500 条 finding / ≤ 4 MB（`CollectorRemote.java:45,60`）；console
   侧默认 `max-batch-size` 也是 500，超界由 agent 先切批，避免"永远被拒的批"。

回归测试：`collector/.../RemoteExportTest.java` 的
`theWireCarriesTheServiceNameInTheAgentBlockTheConsoleDerivesServiceFrom`
用真实 `CollectorPlugin` + 真实 `Taint` + 本机 HTTP 接收器断言
`serviceName` 在 `agent` 块、且在 `findings` 数组之前。

## 3. 隔离测试栈复跑（14 条请求，7 类攻击 + 4 条阴性/边界）

发起：靶场 `run-demo.sh`（`demo.port=19531`），
collector 直连 live console `127.0.0.1:18091`。

请求返回码：`search 200 / greet 200 / exec 200 / search-by-name 200 / order 200 /
file 200 / ssrf 200 / redirect 302 / split 200 / svc-a 200 / format 200 /
safe-greet 200 / order-checked 200 / redirect(相对) 302`。

console `finding` 表（tenant 1 / project 1，`class_name is not null` 的 demo 行）：

```
id|rule|sink|class.method:line|source|param|uri|api_id|seen|grade|first_seen(UTC)|last_seen(UTC)
 1|xss|xss|VulnerableServlet.service:47|http.parameter:name|name|/greet |1|7 |COMPLETE|03:18:37|09:21:14
 3|command-injection|command-execution|VulnerableServlet.service:54|cmd|cmd|/exec |2|6 |COMPLETE|03:18:57|09:21:14
 4|path-traversal|path-traversal|FileReaderBean.read:23|name|name|/file |3|3 |COMPLETE|03:18:57|09:21:15
 5|ssrf|ssrf|OutboundHttpBean.fetch:22|url|url|/ssrf |4|4 |COMPLETE|03:18:58|09:21:16
 6|open-redirect|redirect|RedirectBean.redirect:18|to|to|/redirect |5|4 |COMPLETE|03:18:58|09:21:16
 7|idor|idor|VulnerableServlet.service:88|id|id|/order |6|4 |COMPLETE|03:18:58|09:21:15
 8|sql-injection|sql|Database.findUser:37|q|q|/search |7|10|COMPLETE|03:19:20|09:21:14
25|sql-injection|sql|Database.findUser:37|name|name|/search-by-name |9|3 |COMPLETE|08:53:26|09:21:16
64|sql-injection|sql|Database.findUser:37|http.parameter:id|id|/svc-b |10|1 |COMPLETE|09:21:16|09:21:16
65|template-injection|template|VulnerableServlet.service:124|name|name|/format |9|1 |COMPLETE|09:21:16|09:21:16
```

agent 行与资产行：

```
agent:   id=1 chain-agent  status=OFFLINE  ingested_total=20055  dropped_total=4000  rejected_total=0
         service_name = NULL        ← 见 §5.1
service: id=1 chain-demo-svc (host local-server-001), id=2 chain-demo (host local-server-001)
api:     id=1..10 = /greet /exec /file /ssrf /redirect /order /search /search-by-name /format /svc-b
```

第 11 条正例（demo-smoke 的 `expect_rule /svc-a ... "/svc-b"`）：`/svc-a` 自身无汇、不产行，
它把污点摘要经 `x-open-iast-taint` 头转发给 `/svc-b`，后者的参数是本地常量
`clean-local-id`，只有头里的摘要能让它开火——finding 64 落到 `/svc-b`，跨服务传播成立。

阴性路由：`/safe-greet`（编码器净化）、`/order-checked`（带鉴权作者器）、
`/redirect?to=/relative`（相对目标不可利用）共 0 行。

约 40 秒后 agent 变 OFFLINE：该 demo JVM 已被有意停掉（liveness 语义正常）。

## 4. 三处异常定性（全部结论：**console 侧缺陷**，本仓库无缺陷）

### 4.1 `agent.service_name` 恒为 NULL，但批级 `agent` 块实发了它

- **agent 实发证据**：取证时的临时捕获 `target/t3-wire/captured.jsonl`（已随
  `mvn clean` 清除）解码出 `"serviceName":"t3-wire-svc"`，与 `"agent":{` 同块；
  代码位置 `CollectorPlugin.java:634`。
- **console 侧**：`AgentAuthService.authenticate` → `IngestPipeline.java:150` 取
  `batch.agent().serviceName()` → `IngestWriter.java:93-99` 用它 `resolveService`
  建出 `service` 行（实测 service 1 = `chain-demo-svc` 即此路径建出）。但
  `IngestWriter.describeAgent`（`IngestWriter.java:169-185`）的 UPDATE 只写
  `host_name / app_name / app_version / product_version`，**从不写
  `agent.service_name`**；DB 列存在（`agent.service_name`）。所以 `service` 表
  有正确值、`agent` 行的冗余列没被回填。
- **判定**：console 侧表达不完整。**本仓库不修 console**（只读约定），也不在 agent
  上补字段（不值得为一个冗余列改 wire 契约）。服务层级已由 `service` 表 +
  finding `service_id` 正确表达。

### 4.2 `seen_count` 在同一批折叠时丢计数

- **console 侧位置**：`IngestWriter.java:117-129`——同批 `byFingerprint` 只保留
  `newer(earlier, report)`（`IngestWriter.java:672-676` 比较时间戳），**丢弃被折叠条目的
  计数**，不像跨批 upsert 那样 `seen_count = finding.seen_count + EXCLUDED.seen_count`
  （`IngestWriter.java:349-387`）。
- **live 复现 1**（同批 3 条同指纹、timestamp 相差 1ms）：
  `{"received":3,"queued":3,"accepted":true}`、`ingested_total 10039→10042`，DB 目标行
  `seen_count = 1`（应 3，丢 2）。
- **live 复现 2**（真实过载连发 10 000 条同指纹）：DB `id=66` `seen_count = 20`
  （= 唯一的 20 个整秒数，丢 9 980）。
- **agent 侧**：`CollectorPlugin.emitFrames`（`CollectorPlugin.java:335-365`）的去重键
  = `trace:/scope:身份 + sink + source + 调用点`，`exportedKeys` 是
  `BoundedLru`（上限 `MAX_DEDUPE_KEYS = 20 000`）；同一请求同一汇点同源只发一次，
  是**预期行为**（避免一次请求刷爆控制台）。两个边界测试固定该语义：
  `CollectorDedupeBoundaryTest` 的
  `twoSinksOfDifferentKindsInOneRequestBothExport`、
  `aScopeIdIdenticalToTheOuterOneStillStartsANewRequest`；以及
  `outsideAScopeTheTaintApiIsInertSoNoFindingIsMade`（无 scope 时 `Taint.tag` 只落
  scope 内 store、`Taint.sink` 不被 observe，实测 0 finding——键的空身份分支不可达）。
- **判定**：console 侧缺陷（折叠丢计数）。agent 侧去重正确。

### 4.3 `/search-by-name` 行 payload 显示出 `/format` 的 SQL、uri 却停在旧值

这条是本次复跑**新暴露**的第三处，一开始看着像 traceId 串号，定性后不是。

- **现象**：finding 25（`/search-by-name`，`first_seen 08:53:26`）与 finding 65
  （`/format`，新建 `09:21:16`）`trace_id` 相同
  `5722b848fb466beeb8bb045360d5c8f2`；25 的 payload `argument` 是
  `SELECT id, name FROM users WHERE name = 'SELECT id, name FROM users WHERE x' OR '1'='1'`
  且 `entryRoute="GET /format"`，但 `uri` 列、`http_method`、`api_id` 仍是 `/search-by-name`。
- **根因**：
  1. 两个路由**共用同一汇点与同一参数名**：`/search-by-name` 走
     `Database.findUser(display)`（`VulnerableServlet.java:59-67`、`Database.java:36-37`，
     规则 id `sql-injection`、source 名 `http.parameter:name`、param `name`），`/format` 也走
     `Database.findUser(Formatter.query(name))` 同一行（`VulnerableServlet.java:117-120`）。
  2. console 指纹（`IngestWriter.java:655-670`）= `sha256(rule|sink|class|method|line|source)`，
     **不含路由**——两条 finding 指纹完全相同（实算 sha256 复现
     `3cda694a6fa2…`，与 DB 25 行一致）。
  3. 跨批 upsert（`IngestWriter.java:349-387`）更新 `payload / argument /
     trace_id / span_id / last_seen_at`，但 `uri / http_method` 不在 DO UPDATE 列里
     → 明细串到了"最新一次同指纹的上报"，而 uri 还留着首次插入的 `/search-by-name`。
  4. 同一 `trace_id` 不是 agent 串用上下文：两条 finding 确实来自 `/format` 这一次请求
     （payload timestamp `…76812` 与 `/format` 的 `template-injection` finding 65
     `…76809` 同毫秒级、25 的 upsert `last_seen_at` 也翻到 `09:21:16.812`）。会话中
     `ThreadContext` 的 traceId 由 `ServletPlugin` 在请求线程写；两次请求的 span 分别
     独立生成，日志 `[SERVLET] GET /search-by-name took 62ms` / `GET /format took 8ms`
     分属不同 qtp 线程。
- **判定**：取证要求"同指纹路由折叠"是 console 的产品模型选择（finding 以汇点身份为
  单位），但其后果——**同一行 payload 上的 `entryRoute` 与 `uri`/`api_id` 相互矛盾**——
  属 console 侧缺陷。本仓库的可选改进是在 fingerprint 材料里加 `entryRoute`
  （见 §8 建议 1），但那会改变 console 的指纹兼容性与历史行命中率，需 console 侧
  协同，不在本次 agent 发版内改动。

## 5. dropped 计数在真实过载下的端到端验证

构造：临时驱动 `T3OverloadDriver`（真实 `CollectorPlugin` + 真实 `Taint`，
12000 个 scope 各一条 xss sink），远端指向**不可达**的 `127.0.0.1:19491`。

- agent：stdout `requests=12000 droppedSinceLastReport=2000`；spool
  `D\t2000` + 10 000 行 `F\t` = 3 182 007 B（`MAX_PENDING=10 000` 封顶、丢最旧 2 000）。
- 回放：`T3ReloadCheck <agent key>` 对 live console 18091 →
  日志 `reloaded 10000 findings spooled while the console was unreachable`、
  `dropped=0`、spool 删除。
- DB：`agent.ingested_total 10055→20055`（+10 000）、`dropped_total 2000→4000`
  （+2 000）→ **agent 丢 2 000 与 console 记 2 000 对得上，spool 回放不重复计数**。
- 同一次回放把 `id=66` 的 `seen_count` 推到 20——正是 §4.2 折叠丢计数的反例。

## 6. 对接方需要知道的三条边界

1. **去重语义**：同一请求同一 `(sink, source, 调用点)` 只上报一次；跨请求是否再报取决于
   traceId/scopeId。这对控制台是减负，不是丢报。
2. **折叠语义（console）**：同指纹跨批计 `seen_count`、同批不计数——两者不一致，
   大批量突发时计数偏低。修在 console 侧。
3. **路由与指纹（console）**：finding 的指纹不含路由；共用汇点的路由会折叠进同一行，
   `payload` 与 `uri`/`api_id` 可能不同步。控制台 UI 应以 `payload.entryRoute` 或
   `api` 表为准。

## 7. 交付边界

- 本仓库（agent 端）在被复核链路上的行为**全部正确**：报文契约、`serviceName` 发送、
  去重、`dropped` + spool 回放、心跳、路由采集。三处异常均落在 console 侧或 console
  产品模型上，本次发版不引入任何 console 改动。
- console 侧修复建议按 §8 顺序另立任务（console 仓库）。

## 8. 给 console 的修复建议

1. **`agent.service_name`**：`IngestWriter.describeAgent` 的 UPDATE 加
   `service_name = COALESCE(?, service_name)`；数据源就是 `ticket.serviceName()`。
2. **同批折叠计数**：`IngestWriter.java:117-129` 折叠时累计 `seen_count`（例如
   `newer` 返回时把 earlier 的 `seenCount` 加到候选上），或折叠后按"条数"上报
   `seen_count = 2`。二者都与跨批 upsert 的语义统一。
3. **路由/指纹**：要么把 `entryRoute` 加入 `fingerprintOf` 材料（历史行需迁移），
   要么在 upsert 时同步更新 `uri / http_method / api_id`，并在 UI 以 `payload` 为准。
