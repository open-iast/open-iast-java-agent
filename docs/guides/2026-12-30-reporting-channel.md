# Agent → Console 上报链路协议（0.1.0）

> collector 插件与 `open-iast-console` 的 `/api/v1/agent/ingest` / `/api/v1/agent/ping`
> 之间的完整报文契约：每个字段的发送方（collector 代码位置）与接收方（console 字段），
> 批量/重试/去重/离线/spool/心跳/丢失计数语义，以及本地最小可复现的联调步骤。
>
> 本文是**字段级核对**（T7 产出）；链路实测读数与三处 console 侧异常定性见
> [2026-12-29-agent-to-console-chain.md](2026-12-29-agent-to-console-chain.md)。
> 核对时的 console 检出（只读，`~/github/open-iast/open-iast-console`）：
> `backend/src/main/java/com/github/java/sec/openiast/console/`，下列 console 行号均指该目录。

## 1. 一句话契约

一次 `POST <console>/api/v1/agent/ingest`，`Authorization: Bearer <agent key>`（`oiak_…`），
body 五个顶层键：`batchId`（必有）、`agent`（打开远端导出时必有）、`findings`（必有，可为空数组）、
`routes`（收集到才带）、`dropped`（有丢失才带）。2xx = 这批已进 console 管道、可以丢弃；
其余 = 整批回队头、下一 tick 重试。

```
                 request thread                     flusher thread (1s, fixed delay)
Taint 汇点 ──► CollectorPlugin 去重 ──► findings/ ──► CollectorRemote.add()
                                                  pending（≤10 000 条 / 32 MiB）
                                                          │ flush()：取 ≤500 条 / ≤4 MiB
                                                          ▼
                              POST /api/v1/agent/ingest（JSON，Bearer oiak_…）
                                                          │
                                                          ▼
                     AgentIngestController → IngestPipeline → IngestTransport → IngestWriter
                     （2xx 返回 IngestResponse；4xx/409 是 RFC 9457 problem+json）
```

## 2. 传输层（两端固定值）

| 项 | agent（collector） | console | 备注 |
| --- | --- | --- | --- |
| 方法/路径 | `POST <findingUrl>`，默认配 `…/api/v1/agent/ingest`（`CollectorRemote.java:230`） | `POST /api/v1/agent/ingest`（`ingest/AgentIngestController.java:38`） | 路径不写死：console 侧前缀由部署决定，agent 只要求「以 `/ingest` 结尾」以便推导 ping |
| 鉴权头 | `Authorization: Bearer <findingToken>`（`CollectorRemote.java:245`） | `bearer()`：接受 `Bearer …`，**也接受裸 key**（`AgentIngestController.java:74-84`） | console 只存 SHA-256 哈希 + 前缀（`agent/AgentService.java:56-58`） |
| 内容类型 | `Content-Type: application/json`（`CollectorRemote.java:244`） | Spring `@RequestBody` 反序列化 | — |
| 超时 | connect 3 000 ms / read 5 000 ms（`CollectorRemote.java:233-234`） | 无显式超时配置 | 慢 console 只占 flusher 线程，不占业务线程 |
| 成功判定 | `code/100 == 2`（`CollectorRemote.java:247-249`） | 200 + `IngestResponse`（`AgentIngestController.java:38-47`） | **不读响应体**：计数、`errors` 都不被 agent 消费，见 §7 |
| 失败 | `IOException("console answered HTTP <code> <code>")`（`CollectorRemote.java:249`，`errorCode` 截取 RFC 9457 的 `code`，`CollectorRemote.java:255-288`） | RFC 9457：`status/title/detail` + `code`（`common/ApiExceptionHandler.java:8-60`） | 日志里的 `<code>` 就是 `BATCH_TOO_LARGE` 这类稳定机器串 |

console 的稳定错误码（agent 日志可见）：

| HTTP | `code` | 触发 |
| --- | --- | --- |
| 401 | `AGENT_KEY_REQUIRED` / `AGENT_KEY_INVALID` | 无头 / 未知 key（`AgentAuthService.java:45-60`） |
| 403 | `AGENT_REVOKED` | agent 被停用（`AgentAuthService.java:51-63`） |
| 400 | `EMPTY_BATCH` / `BATCH_TOO_LARGE` / `VALIDATION_FAILED` | 空批 / 超 `max-batch-size`（500，`resources/application.yml:94`）/ 反序列化失败 |
| 400 | `NO_PROJECT` / `UNKNOWN_PROJECT` | 未绑定项目且没给可用的 `agent.projectKey`（`IngestPipeline.java:101-108, 187-201`） |
| 409 | `INGEST_UNAVAILABLE` | 传输层拒收（关停中/队列不可用），**可重试**（`IngestPipeline.java:168-175`） |
| 409 / 400 | `DUPLICATE` / `INVALID_FIELD` | 唯一索引竞争 / 字段超长（`ApiExceptionHandler.java:70-90`） |

## 3. 顶层 body 与逐字段对照

### 3.1 顶层键

| 键 | 类型 | agent 发送条件 | collector 代码 | console 字段 | console 行为 |
| --- | --- | --- | --- | --- | --- |
| `batchId` | string | 总是 | `"collector-<millis>"`，`CollectorRemote.java:217` | `IngestBatch.batchId` | 回显（`IngestResponse.batchId`）；重复批次无害 |
| `agent` | object | `findingUrl` 模式总是（`setAgentJson`，`CollectorPlugin.java:165`） | §3.2 | `IngestBatch.agent`（`ingest/IngestBatch.java:11`） | 未绑定 agent 可用 `projectKey` 首次绑定项目（`IngestPipeline.java:187-201`） |
| `findings` | array | 总是（可为 `[]`） | `CollectorRemote.java:221` | `List<FindingReport>` | 逐条校验、超长截断、同批按指纹折叠 |
| `routes` | array | 队列非空才带（`CollectorRemote.java:222-224`） | §3.3 | `List<RouteReport>`（null 兼容旧 agent） | 写入 service/api 资产模型 |
| `dropped` | number | 本轮有丢失才带（`CollectorRemote.java:225-231`） | §5 | `Long dropped`（null 兼容） | 累加进 `agent.dropped_total`（`IngestWriter.java:203-213`） |

### 3.2 `agent` 块（批级自述，`CollectorPlugin.java:621-636`）

| 键 | agent 默认值 | console 字段 | console 落库/用途 |
| --- | --- | --- | --- |
| `hostName` | `InetAddress.getLocalHost().getHostName()`（`CollectorPlugin.java:678-683`） | `AgentReport.hostName` | `describeAgent` 写 `agent.host_name`（`IngestWriter.java:169-185`） |
| `appName` | 主类名去 `.jar`（`CollectorPlugin.java:690-…`） | `AgentReport.appName` | `agent.app_name`；服务层级回退名（`IngestPipeline.java:158`：`serviceName == null ? appName : serviceName`） |
| `appVersion` | 空串→`null` | `appVersion` | `agent.app_version` |
| `productVersion` | jar 的 `pom.properties` 版本（`CollectorPlugin.java:714-…`，当前 `0.1.0`） | `productVersion` | `agent.product_version` |
| `projectKey` | 空串→`null` | `projectKey` | 仅当 agent 未绑定时用于绑定（`IngestPipeline.java:187-201`） |
| `serviceName` | 空串→`null` | `serviceName` | 解析 `service` 行（`IngestWriter.java:98`）；**`agent.service_name` 冗余列不回填**（console 侧已知缺陷，见链路文档 §4.1） |

### 3.3 `routes[]` 元素（`SpringRouteCollector.java:96-118`）

| 键 | agent 来源 | console `RouteReport` | console 行为 |
| --- | --- | --- | --- |
| `httpMethod` | 注解动词，缺省 `ANY`（`SpringRouteCollector.java:411`） | `httpMethod` | `observeApi` 建/更新 `api` 行（`IngestWriter.java:270-293`） |
| `path` | 类级 `@RequestMapping` 前缀 + 方法路径（`SpringRouteCollector.java:453-…`） | `path` | **唯一必填**，空则跳过该条 |
| `controller` | 类名 | `controller` | api 行属性 |
| `handler` | 方法名 | `handler` | 同上 |
| `parameters` | 方法描述符解析出的类型名 JSON 数组（`SpringRouteCollector.java:151-…`） | `parameters`（字符串） | 同上 |
| `description` | 目前始终 `null` | `description` | 同上 |

agent 侧只收集 **Spring 映射注解**；同一 `METHOD path` 只上报一次（`SpringRouteCollector.java:50,70`）。
路由队列上限与 findings 同为 `MAX_PENDING`，超出丢最旧、**不计入 `dropped`**（`CollectorRemote.java:103-111`）。

### 3.4 `findings[]` 元素（18 键，`CollectorPlugin.java:507-531`）

| 键 | 类型 | console `FindingReport` | console 落库/用途 | 差异 |
| --- | --- | --- | --- | --- |
| `ruleId` | string | `ruleId` | `finding.rule_id`（空则回退 sink，`IngestWriter.java:528`） | — |
| `severity` | string | `severity` | 枚举 `CRITICAL/HIGH/MEDIUM/LOW/INFO`；无法解析→`MEDIUM`（`IngestWriter.java:684-692`） | agent 规则包只用 `CRITICAL/HIGH/MEDIUM`，在枚举内 |
| `sink` | string | `sink` | `finding.sink`；**空/缺→该条被拒**并记 `ingest_rejection`（`IngestPipeline.java:112-118`），同批其余照常入队 | — |
| `source` | string | `source` | `finding.source` + `source_type`/`source_name`/`param_name`（`:` 分割，`IngestWriter.java:564-577`） | — |
| `argument` | string | `argument` | 超过 `max-payload-chars`（默认 8 192，`application.yml:98`）保留前缀并标 `truncated`（`IngestPipeline.java:119-127` + `IngestWriter.java:537-551`） | — |
| `start` / `end` | number | `Integer start/end` | 切片位置（`end > start` 才落 slice 列，`IngestWriter.java:552-555`） | — |
| `className` | string | `className` | `finding.class_name`（≤512） | — |
| `methodName` | string | `methodName` | `finding.method_name`（≤256） | — |
| `line` | number | `Integer line` | `finding.line_number` | — |
| `traceId` | string | `traceId` | `finding.trace_id`（≤64） | — |
| `spanId` | string | `spanId` | `finding.span_id`（≤64） | — |
| `entryRoute` | string | `entryRoute` | 拆成 `http_method`+`uri`（`IngestWriter.java:600-612`）并 `observeEntryRoute` 建 api 行（`IngestWriter.java:522-524`） | **agent 从发**（`"GET /orders/{id}"`：`RequestRouteInterceptor` 写请求属性、`CollectorPlugin.currentEntryRoute` 读取）；console 只取用不要求 |
| `clientIp` | string | `clientIp` | `finding.client_ip`（≤64，`IngestWriter.java:613`） | — |
| `stackTrace` | string | `stackTrace` | 决定 `evidence_grade`（`COMPLETE/PARTIAL/MINIMAL`，`IngestWriter.java:616-620`）、`full/top/bottom_stack` | — |
| `timestamp` | number（epoch ms） | `Long timestamp` | `first_seen_at`/`last_seen_at`（缺省用 flush 时刻，`IngestWriter.java:562`） | — |
| `fingerprint` | string | `fingerprint` | **agent 不发**（18 键里没有）；console 用 `sha256(ruleId|sink|className|methodName|line|source)` 派生（`IngestWriter.java:655-670`） | 设计如此：agent 的去重键是 trace+scope 身份，不适合当跨请求指纹 |
| `serviceName` | — | `serviceName` | 从批级 `agent` 块取（`IngestPipeline.java:158`）；finding 级不重复 | — |
| `truncated` | — | `Boolean truncated` | **console 设置**，agent 不发 | — |

### 3.5 `routes[]` 的顺带语义

`routes` 与 `findings` 分开：只有路由、无 finding 的批次照样发布（`IngestPipeline.java:141-146`）；
路由的成功确认**只移除本次 POST 带走的那几条**（`CollectorRemote.java:166-173`），
POST 期间新收集的不清（回归：`RemoteChannelTest.aRouteCollectedDuringAPostStillReachesTheConsole`，:…）。

## 4. 批量、边界与重试

| 规则 | 值 | 代码 |
| --- | --- | --- |
| 一个 POST 最多 finding | **500**（console `max-batch-size` 默认 500，`application.yml:94`） | `CollectorRemote.java:45`，`takeBatch()` :181-195 |
| 一个 POST 最多字节 | 4 MiB；**首条即使超预算也发**（避免一大条堵死缓冲） | `CollectorRemote.java:60, 190-193` |
| 缓冲上限 | 10 000 条 / 32 MiB；超出丢**最旧**并计数 | `CollectorRemote.java:54,57, 90-101, 197-207` |
| 发送节奏 | 启动后 1 s 首次，之后**固定延迟 1 s** 一次；一次 `flush()` 循环直到 buffer 空 | `CollectorPlugin.java:184`；`CollectorRemote.flush()` :139-176 |
| 失败重试 | 首个非 2xx/IO 失败：未发出去的批次 `addFirst` 回队头、`dropped` 计数加回、重新 `boundLocked()`，异常抛给 flusher（下 tick 重试） | `CollectorRemote.java:153-164`；回归 `RemoteChannelTest.aFailedPostKeepsTheBatchAndTheDroppedCounter` ;`flushRemote` 吞异常只打 stderr（`CollectorPlugin.java:796-802`） |
| 关停 | `shutdownNow` + 等 5 s → 最后一次 `flushRemote()` → `spill()` | `CollectorPlugin.java:807-822` |
| console 侧并发 | 请求线程只做鉴权 + 校验 + 入队，不写库；200 是"进了管道"的承诺 | `IngestPipeline` 类注释 :23-31 |
| console 侧再兜底 | 本地传输队列满→按 agent 的 holding 区（`max-holding-per-agent` 默认 5 000），仍溢出→丢最旧并计 `dropped_total` | `ingest/LocalIngestTransport.java:23-31, 147-157` |

**两端丢计数在同一个 `agent.dropped_total` 上相加**：agent 丢的（`dropped` 字段）与 console
自己丢的（holding 溢出）都进这一个数，所以 UI 上 `dropped_total` = "链路上任何一处丢掉的总和"
（`IngestWriter.java:203-213`）。

## 5. 离线 spool 格式（重启不丢窗口）

文件：`spoolFile`，默认 `<工作目录>/open-iast-spool.jsonl`（`CollectorPlugin.java:738-742`，
经 `plugin.getConfig` 注入 `CollectorRemote`，`CollectorPlugin.java:164`）。

```
D\t<droppedSinceLastReport>        ← 首行，上次未上报的丢失计数
F\t<finding JSON>                  ← 每行一个待发 finding
R\t<route JSON>                    ← 每行一个待发 route
```

- 写：shutdown 时 `spill()`；先写 `.<name>.tmp` 再 `ATOMIC_MOVE` 覆盖（`CollectorRemote.java:318-336`），
  JSON 内的换行被替换为空格，保证一行一条。
- 读：下次启动的 `init()` 里 `reload()`（在 flusher 启动前，`CollectorPlugin.java:166`）：
  逐行解析，`D` 加回 `droppedSinceLastReport`，`F`/`R` 入队并 `boundLocked()`，成功后删除文件；
  无法解析的行跳过（截断的最后一行不致命），整个文件损坏则丢弃并打 stderr（`CollectorRemote.java:344-397`）。
- 回归：`RemoteChannelTest.aSpilledBufferIsReloadedOnTheNextStart` / `aCorruptSpoolIsDiscardedRatherThanFatal` / `PluginSpillOnDestroyTest.destroySpillsWhatAClosedConsoleRefused`。

## 6. 心跳（`/ping`）

- URL 推导：`findingUrl` 去尾部 `/`，若以 `/ingest` 结尾则换成 `/ping`，否则**不 ping**
  （`CollectorPlugin.java:169-175`）。即 console 路径不是 `…/ingest` 时心跳静默关闭，不猜。
- 节奏：启动后 10 s 首次，之后固定延迟 20 s（`CollectorPlugin.java:187`）。
- 请求：`GET`、connect 3 s / read 5 s、`Authorization: Bearer <findingToken>`（`CollectorPlugin.java:750-780`）。
- 成功/失败：非 2xx 打 stderr；异常吞掉（下一 tick 重试，`CollectorPlugin.java:771-778`）。
- console：`GET /api/v1/agent/ping` → `touch(agent)` 记 `last_seen_at`（5 s 合并窗口、异步写，
  `agent/AgentAuthService.java:68-90`）；`stale-after` 默认 **2 分钟**没动静才置 OFFLINE
  （`agent/AgentMaintenance.java:26-33`、`ConsoleProperties.java:188`）。
- 回归：`RemoteChannelTest.theHeartbeatHitsTheSiblingPingEndpoint`。

## 7. 去重与幂等（三层，各管各的）

1. **agent 的请求内去重**（`CollectorPlugin`，`MAX_DEDUPE_KEYS = 20 000`，`CollectorPlugin.java:118-133`）：
   同一请求内同一 `(sink, source, 调用点)` 只发一条；键 = `trace:`/`scope:` 身份 + 上述三元组。
   跨请求是否重复上报取决于 traceId/scopeId。
2. **console 的同批折叠**（`IngestWriter.java:119-129`）：同一批里同指纹只保留最新一条。
3. **console 的跨批 upsert**（`IngestWriter.java:349-388`）：`ON CONFLICT (project_id, agent_id, fingerprint)`
   → 计 `seen_count`、推进 `last_seen_at`、已关闭的 finding 被再次上报即**重开**。

**响应体不被 agent 消费**：`IngestResponse` 里的 `received/queued/rejected/errors/accepted`
是给运维与前端看的；agent 只看 HTTP 状态码，2xx 后不再重发整批（部分拒绝的 finding
（如无 `sink`）不会由 agent 重试，console 已记录到 `ingest_rejection`）。这是有意的简单化，
代价是 agent 日志里不出现逐条拒绝原因。

## 8. 本地起 console + 配 agent 的最小可复现步骤

前置：JDK 8+、Maven、Docker（console 仓库的 `run-dev.sh` 自起 postgres:16 容器）。

### 8.1 起 console（只在本机回环）

```bash
# 仓库：~/github/open-iast/open-iast-console（独立仓库）
cd ~/github/open-iast/open-iast-console
# 后端默认 18082；run-dev.sh 里 compose 的 postgres 暴露 15433。它默认绑每个接口，
# 只想本机可见时把 interface 绑回环（不要 0.0.0.0）：
BACKEND_PORT=18082 ./run-dev.sh
#   首次启动的日志里有 bootstrap@open-iast.local 的初始密码（只打印一次，不落文件）。
#   等到：curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18082/api/v1/agent/ping
#   返回 401（= 服务在跑、要鉴权）
```

> 注意：`run-dev.sh` 用 `--server.address=0.0.0.0` 起后端、Vite 也对局域网开放。在共享主机上
> 只做本机联调时，把访问限制回 `127.0.0.1`（Vite 用 `--host 127.0.0.1`，Spring 用
> `--server.address=127.0.0.1`），不要长期开公网/局域网监听。

### 8.2 建项目、发 agent key、把 key 落到 600 权限文件

```bash
BASE=http://127.0.0.1:18082
PW=<bootstrap 密码>          # 只从终端输入，不要写进仓库/脚本
TOKEN=$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"bootstrap@open-iast.local\",\"password\":\"$PW\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["accessToken"])')
PROJECT=$(curl -s -X POST "$BASE/api/v1/projects" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"key":"local-demo","name":"Local Demo"}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
# rawKey 只回显一次；落到 600 文件，终端只打长度和前缀
umask 077
curl -s -X POST "$BASE/api/v1/agents" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "{\"name\":\"local-demo-agent\",\"projectId\":$PROJECT}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["rawKey"])' > data/agent-key.txt
chmod 600 data/agent-key.txt
python3 - <<'PY'
key = open("data/agent-key.txt").read().strip()
print(f"agent key: len={len(key)} prefix={key[:5]}… (content kept in data/agent-key.txt, 600)")
PY
```

### 8.3 配 agent 并起靶场（collector 走 console，而不是 JSONL）

靶场的 agent 配置模板是 `modules/src/main/resources/weaver-demo.yml`；`run-demo.sh` 会把它
复制成 `modules/target/iast-demo.yml`。让 collector 连 console 有两种写法，二选一：

```bash
# 写法 A（推荐）：临时副本里改 open-iast-collector 段，不动仓库文件
sed -e 's#findingFile: DEMO_ROOT/target/open-iast-findings.jsonl#findingUrl: http://127.0.0.1:18082/api/v1/agent/ingest\n    findingToken: "'"$(cat data/agent-key.txt)"'"\n    spoolFile: DEMO_ROOT/target/open-iast-spool.jsonl#' \
  modules/target/iast-demo.yml > modules/target/iast-demo-console.yml
chmod 600 modules/target/iast-demo-console.yml
# 用 IAST_CONFIG 指过去：run-demo.sh 默认会用模板重新生成 modules/target/iast-demo.yml，
# 不指过去的话刚改好的 collector 段会被下一次生成冲掉、退化成文件 sink。
IAST_CONFIG=modules/target/iast-demo-console.yml ./run-demo.sh   # PORT=18080（默认；被占用就换）

# 写法 B：只用 -D 覆盖单键（不涉及模板）
EXTRA_JAVA_OPTS="-Dweavergirl.plugin.open-iast-collector.findingUrl=$BASE/api/v1/agent/ingest \
  -Dweavergirl.plugin.open-iast-collector.findingToken=$(cat data/agent-key.txt)" \
  ./run-demo.sh
```

> **key 不许出现在 `ps` 里**：写法 B 的 `-D` 会把 key 进进程命令行；共享主机上用写法 A
> （key 在 600 权限的配置文件里）。两种写法都别把 key 写进 `server-url.txt`、文档、日志。

### 8.4 打通验证（脚本可断言的最小集合）

```bash
# 1) 三种攻击各打一次：SQL 注入 / XSS / 命令执行
curl -s "http://127.0.0.1:18080/search?q=1%27%20OR%20%271%27%3D%271" >/dev/null
curl -s "http://127.0.0.1:18080/greet?name=%3Cscript%3E" >/dev/null
curl -s "http://127.0.0.1:18080/exec?cmd=id" >/dev/null
sleep 3
# 2) agent 端确认走了 console（日志含 exporting findings to console；不应再有 JSONL 增长）
# 3) console 端确认入库（agent 行 + finding 行）：
curl -s "$BASE/api/v1/agents" -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import sys,json; [print(a["name"], a.get("status"), a.get("ingestedTotal"), a.get("droppedTotal")) for a in json.load(sys.stdin)]'
# 4) 心跳：等 ≤30 s，再查上一步，status 应为 ONLINE；再停掉靶场，2 分钟后应为 OFFLINE
```

验收口径（见配套任务 T8）：console 里 `finding` 行的 `rule_id` 分布与 agent 端
`target/open-iast-findings.jsonl`（若同时开文件导出）一致、agent 行 `last_seen` 前进、
`dropped_total = 0`。

### 8.5 一条命令跑完整链路：`scripts/ci/console-e2e.sh`

上面 8.1–8.4 是手工步骤；真要做回归就一条命令：

```bash
bash scripts/ci/console-e2e.sh          # 自建临时 postgres + console + 两次靶场，全绿退出 0
KEEP_PG=1 bash scripts/ci/console-e2e.sh   # 保留数据库容器供事后查表
```

脚本自己做的事，以及每一步为什么这样做：

- **端口全部现取**：`free_port()`（python 绑 `127.0.0.1:0`）给 pg / console / 靶场各拿一个空闲端口；
  本机 18080/19080 被别的容器和 docker-proxy 占着，写死端口会让脚本在别人机器上随机失败。
- **临时 postgres**：`docker run --network host ... postgres:16-alpine -c port=$PG_PORT`。
  用 host 网络 + `-c port` 是因为本机默认 bridge（docker0）已丢，新建容器走 bridge 直接
  `Device does not exist`；host 网络下 pg 只在该端口可达，run 结束 `docker rm -f` 清掉。
- **console 只绑回环**：`java -jar open-iast-console.jar --server.port=$CONSOLE_PORT
  --server.address=127.0.0.1`，并以 `ss -ltn` 的**监听地址集合**断言（JVM 会把回环报成
  `[::ffff:127.0.0.1]`，所以判据是「地址属于回环」而不是「字面量等于 127.0.0.1」）。
- **密钥不落屏**：bootstrap 一次性密码从首启日志读（`grep -A4 "Created the bootstrap
  administrator"`），登录后 `POST /api/v1/projects`、`POST /api/v1/agents` 拿 `rawKey`，
  写入 `target/console-e2e/agent-key`（`umask 077` + `chmod 600`），终端只打
  `len=48 prefix=oiak_…`。跑完 `trap cleanup` 一并删容器、杀 console 和靶场。
- **两次靶场**（原因见本文件头注和 §3.5）：`findingUrl` 与 `findingFile` 在 collector 里互斥
  （`CollectorPlugin.init` 一旦 URL 非空就返回，不建文件 sink），所以「文件 vs 库一致」不能靠
  一次 run 自比。A 跑文件 sink、B 跑 console sink，**同一份 14 条请求序列**：

  ```
  /search?q=1' OR '1'='1        /search-by-name?name=…   /split?name=…   /svc-a?name=…
  /greet?name=<script>…         /format?name=…           /exec?cmd=id
  /order?id=42   /order-checked?id=42
  /file?name=../../../etc/passwd        /ssrf?url=http://169.254.169.254/
  /redirect?to=http://evil.example      /redirect?to=/local/path
  /safe-greet?name=<script>…（负样本）
  ```

  两 run 前各做 3 轮 `/search`+`/greet` 预热，避免织入 sweep 和 JIT 的冷启动把首批 finding
  记到被断言的请求上。
- **比对口径是「指纹元组」不是行数**：console 按
  `sha256(ruleId|sink|className|methodName|line|source)` 唯一化，并把**同一批**里的重复折叠成
  一行（`seen_count` 累加）。所以脚本对文件侧也算 distinct 元组数，per-rule 计数也按
  distinct 元组分组——否则预热重复的 sql-injection 会让两端数字差 9 vs 3，看起来像丢数据，
  其实是「行数 vs 唯一键」两种口径。（本节首版就踩了这个口径坑，已修正。）
- **心跳单独等**：collector 每 20 s 一次 `/ping`（§6），脚本在 B 结束后轮询
  `agent.last_seen_at` 直到离开旧值，最多 60 s。

一次实测（2026-12-30，本机，throwaway 库，pg 33981 / console 49837）：

```
console listeners: [::ffff:127.0.0.1]:49837            ← 回环唯一
run A: 19 finding line(s) → 10 distinct fingerprint tuple(s)
console: distinct findings=10, seen_count sum=16, agent.ingested_total=19
console: agent.dropped_total=0, last_seen_at=2026-12-29 20:39:59.566366+00
console: api (route) rows=11
ok   distinct findings: agent file 10 = console 10
ok   rule ids match: command-injection idor open-redirect path-traversal sql-injection ssrf template-injection xss
ok   per-rule counts match (command-injection 1,idor 1,open-redirect 1,path-traversal 1,sql-injection 3,ssrf 1,template-injection 1,xss 1)
ok   agent exports to http://127.0.0.1:49837/api/v1/agent/ingest (run-b log)
ok   no failed POST in the agent log
ok   agent last_seen_at moved: <null> -> 2026-12-29 20:39:59.566366+00
ok   agent.dropped_total=0
ok   agent.ingested_total=19
ok   spool file empty (no spill)
ok   route reports landed: 11 api row(s)
all assertions passed
```

几处能直接读出来的事实：19 行 → 10 元组的折叠发生在 console 同批去重上；`ingested_total=19`
说明 agent 侧答应的是 19 条（不是 10），与文件侧行数一致——两端各自的口径都对得上。
`agent (null)` 起点是因为这个 agent 是刚建的，第一次触达就是 B 的首次 ingest。

产物都在 `target/console-e2e/`（不进仓库）：

| 文件 | 内容 |
| --- | --- |
| `assertions.txt` | 每一条断言 + 两端计数 + 最后按 rule 列出的库内行 |
| `console.log` | console 首启（含 bootstrap 一次性密码行）与 ingest 日志 |
| `run-a.log` / `run-b.log` | 两次靶场的 agent 日志（B 里应见 `exporting findings to console …`） |
| `findings-file-mode.jsonl` | A 的文件 sink 输出（基准） |
| `file-tuples.txt`、`counts-file.txt`、`counts-console.txt` | 比对用的中间表 |
| `iast-file.yml` / `iast-remote.yml` | 两次运行的 collector 配置（后者 600 权限，含 agent key） |
| `agent-key` | 600 权限，只供脚本自用 |

配套改动是 `run-demo.sh` 新增 `IAST_CONFIG` 旁路：调用方已写好配置时直接用它，不再用模板
覆盖（否则会把调用方的 collector 段冲掉，远程模式就退化成文件 sink）。因此 §8.3 写法 A 也可以
写成 `IAST_CONFIG=modules/target/iast-demo-console.yml ./run-demo.sh`，比 sed 完再赌 run-demo
不覆盖更稳。

## 9. 两端差异清单（T7 结论：**0 条需改 agent 端**）

| # | 观察 | 定性 | 处置 |
| --- | --- | --- | --- |
| 1 | agent 不发 `fingerprint`，console 自行派生 | **设计内**：agent 去重键是请求身份，不适合跨请求指纹 | 记录于 §3.4；不改 |
| 2 | agent 不看 `IngestResponse` 的 `rejected/errors` | **设计内**：2xx=整批承诺，部分拒绝记 console 的 `ingest_rejection` | 记录于 §7；不改 |
| 3 | `agent.service_name` 冗余列不回填 | console 侧缺陷（service 表已正确建行），不影响 finding | 链路文档 §4.1 已记录，console 仓库修 |
| 4 | 同批折叠丢 `seen_count` | console 侧缺陷 | 链路文档 §4.2，console 仓库修 |
| 5 | 指纹不含 `entryRoute`，共用汇点路由折叠成一行 | console 产品模型 + 需协同的改进 | 链路文档 §4.3/§8，不在 agent 发版内动 |
| 6 | spool 注释写 `F <json>` 而实际是 `F\t<json>` | **文档与代码不一致**（本次修） | 改 `CollectorRemote.spill()` 的注释为 `D\t/F\t/R\t` |
| 7 | `dropped`/`routes` 两键的可选性、数字形态无回归测试（链路文档 §2 只有散文） | 测试缺口 | 新增 `RemoteChannelTest.theWireCarriesTheDroppedCounterOnlyWhenThereWasLoss` |

字段级结论：§3 的每个键在 console 侧都有对应接收字段且语义一致，无"发了但 console 读不到"
的键；`serviceName`（批级）与 `entryRoute`（finding 级）两条产品侧新增字段都按 console
的兼容构造器接收（旧 15 参 / 5 参形态仍可反序列化，`ingest/FindingReport.java:44-71`、
`ingest/IngestBatch.java:24-35`）。

## 10. 测试锚点

| 契约点 | 回归测试（collector 模块） |
| --- | --- |
| 500 条切批、条数不超界 | `RemoteChannelTest.findingsAreSplitIntoBatchesTheConsoleAccepts` |
| agent 块每 POST 都带 | `RemoteChannelTest.everyPostCarriesTheAgentIdentityBlock` |
| 失败回队头 + 垃圾保留 | `RemoteChannelTest.aFailedPostKeepsTheBatchAndTheDroppedCounter` |
| `dropped` 只在该带时带、数字形态 | `RemoteChannelTest.theWireCarriesTheDroppedCounterOnlyWhenThereWasLoss` |
| 缓冲上限与丢计数 | `RemoteChannelTest.theBufferDropsTheOldestPastItsBoundAndCountsIt` |
| spool 往返 / 损坏丢弃 / 关停溢出 | `RemoteChannelTest.aSpilledBufferIsReloadedOnTheNextStart`、`aCorruptSpoolIsDiscardedRatherThanFatal`、`PluginSpillOnDestroyTest.destroySpillsWhatAClosedConsoleRefused` |
| 路由 POST 期间新增不被清 | `RemoteChannelTest.aRouteCollectedDuringAPostStillReachesTheConsole` |
| 心跳打 `/ping` | `RemoteChannelTest.theHeartbeatHitsTheSiblingPingEndpoint` |
| `serviceName` 在 agent 块、Bearer 头 | `RemoteExportTest.theWireCarriesTheServiceNameInTheAgentBlockTheConsoleDerivesServiceFrom`、`findingsAreBatchedIntoOnePostAndCarryTheAgentKey` |

> 上表 10 条在 `mvn -o -q test -pl collector -Djacoco.skip=true -Dspotbugs.skip=true
> -Dcheckstyle.skip=true` 下全绿（本模块 8 个测试类共 29 条，0 失败 0 错误；整仓
> `mvn -o test` 亦 exit 0、无失败）。
