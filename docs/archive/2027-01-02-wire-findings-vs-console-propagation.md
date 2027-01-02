# 在线期：finding 真的进了 console，但污点变形链从头到尾没上过线

> **已被取代（2027-01-02）。** 本文写于 T3 之前，结论「wire 上 16 个 finding 字段没有变形链」已经过时：`propagationPath` 已上 wire（实测 55 帧带链）。保留作现场记录，当前结论见 [design/2027-01-02-findings-and-chains-across-outages.md](../design/2027-01-02-findings-and-chains-across-outages.md)。

**一句话结论：** 解析一下运行中的 POST body，再读 console 的库行与它的做法：agent 一次上报只发 16 个字段，**其中没有任何一个承载变形链**（log 上「chain-shaped keys on the wire: NONE」），而 console 展示给前端的那条"链路"是 `PropagationMapper` 从已存的 `full_stack` 等列**逐帧重构**出来的，前端节点数与真实变形链（`KEEP -> TRIM -> CONCAT -> KEEP`）毫无关系。finding 本身已确认完整入库（规则 id、方法、切片、traceId/spanId 全部一致）。
想验证「链路真的上传成功过」，答案是**没有**，不是格式不符、也不是被 console 丢弃：这一路从 agent 的造包函数开始，是两段互不相干的输出，没有字段把它们连起来。

- 脚本：`scripts/ci/t2-wire-probe.sh`（本次新增，观测点是 loopback 黑箱代理，console 一次没改）
- 全部读数都在 `target/console-wire-probe/`：`readings.txt`、`wire-body.raw`、`wire-findings.jsonl`、`flows.jsonl`、`propagation.json`
- 本文里的行号来自两个仓库：`open-iast-java-agent/…` 与 `open-iast-console/backend/…`

## 一、怎么截到真实报文（可复现）

```bash
bash scripts/ci/t2-wire-probe.sh
```

脚本做这几件事，都是实际命令：

1. 一次性 postgres（容器名 `oia-wire-pg-<ts>`）+ console jar，都只听 `127.0.0.1`，端口由内核分配。
2. **loopback 黑箱代理**监听一个空闲端口；demo 的 `findingUrl` 指向代理，代理原样转发到 console
   的 `/api/v1/agent/ingest`，POST body 写成 `wire-body.raw` 并旁观 console 的 HTTP 状态。
   这也是**为什么 console 一行代码都没改就能截到它**：上报是普通 HTTP POST，代理在中间看到的就是全部。
3. demo 与 e2e 完全相同的配置（`adaptiveSampling: false`、`flowFile` 指 `target/console-wire-probe/flows.jsonl`），
   每条请求都编码了变形链：`/search?q=1' OR '1'='1` 先被 trim 再与 SQL 前缀 concat，最后作为
   `Statement.execute` 的参数出 sink。
4. 请求结束后从 psql 读该项目下 finding 行的列子集与 payload；再以管理员 token 调
   `GET /api/v1/findings/{id}/propagation`。

解析时**不打印** bootstrap 密码、agent key、任何原文：报告里只写字段集合、列名集合与长度。

## 二、wire 上到底是什么（逐字段）

```
envelope keys: agent,batchId,findings
finding frames: 1
frame field union (16):
  argument,className,clientIp,end,entryRoute,line,methodName,ruleId,
  severity,sink,source,spanId,stackTrace,start,timestamp,traceId
chain-shaped keys on the wire: NONE
```

与 agent 构造报文的函数逐一对应——`CollectorPlugin.json(...)`（`collector/src/main/java/com/github/java/sec/openiast/collector/CollectorPlugin.java:512-538`）发出的 16 个字段就是上面这些，没有更多也没有更少。

| 字段 | 来自哪 | 是否承载变形链 |
| --- | --- | --- |
| `ruleId / severity / sink / source / argument / start / end` | 规则命中与污点切片 | 否（只是 sink 处最终的字符串切片） |
| `className / methodName / line` | 调用栈上的 sink 帧 | 否（是 sink 调用点，不是源到 sink 的路径） |
| `traceId / spanId / entryRoute / clientIp / timestamp` | 请求身份 | 否（只做关联，不描述变形） |
| `stackTrace` | entry 到 sink 的**方法帧** | 否（是调用级别，不是取值经历的变形步骤；`KEEP->TRIM->CONCAT` 在这个字段里不存在） |

变形链此时就在本地放着：同一次运行的 `flows.jsonl` 有 12 行，首行

```
{"trace":"service.VulnerableServlet","flows":[{"sink":"sql","sources":["http.parameter:q"],"path":"KEEP -> TRIM -> CONCAT -> KEEP"}]}
```

**它从未离开 agent 进程。** 写入者是 `StoreEngine.report()`（`core/src/main/java/com/github/java/sec/openiast/core/StoreEngine.java:947-975`），与 collector 的上报队列没有交点；`CollectorRemote.post()`（`collector/.../CollectorRemote.java:211-246`）拼 body 时只拼接 `findings` 队列里那 16 字段的 JSON 字符串。

## 三、console 侧的同一个 finding：入库行 + 它的"链路"从哪来

同一次运行，console 该项目的行数为 1（无错、无重复）。读出的列：

```
finding columns: id,tenant_id,...,trace_id,span_id,payload,payload_bytes,truncated,
  ...top_stack,bottom_stack,full_stack,http_method,uri,client_ip,language,evidence_grade,reopen_count
chain-named columns in finding: NONE
```

**整个 finding 表没有一个列承载"变形链"**（脚本按 flow/path/chain 命原子查过列名）。`payload` 列
是 console 用自己的 19 字段 record **重新序列化**的结果，不是 agent 原文的回放：
`IngestWriter.json(FindingReport, String)`（`open-iast-console/backend/.../ingest/IngestWriter.java:625-652`）
逐字段重建 `new FindingReport(...)` 再写库，所以即使 agent 多加一个字段，它也到不了这一列。

`GET /api/v1/findings/{id}/propagation`（`open-iast-console/backend/.../web/FindingController.java:60-63`
→ `FindingService.propagation(...)` → `PropagationMapper.of(...)`）返回：

```
origin keys: kind,label,name,value
stages: 2 -> com.example.openiast.demo.VulnerableServlet.service > com.example.openiast.demo.Database.findUser
sink keys: className,kind,line,methodName,ruleId,severity,sliceEnd,sliceStart
request keys: apiMethod,apiPath,clientIp,method,spanId,traceId,uri
evidenceGrade: COMPLETE
degradedReason: None
```

`stage` 的语义在 `PropagationMapper` 的类注释里写得很直白——**"The chain is reconstructed,
never replayed"**（`open-iast-console/backend/.../finding/PropagationMapper.java:9`，取数在 `:44`：`f.getFullStack()`）。
也就是说：这 2 个 stage 依次是**方法调用帧**（`VulnerableServlet.service` → `Database.findUser`），
和 `flows.jsonl` 里的 `KEEP -> TRIM -> CONCAT -> KEEP` 是两回事。拿它当"已上传的污点链路"
会得出错误判断：前端第一次看到时它是 `COMPLETE`（因为栈存在），但栈不是变形链，**这份
`COMPLETE` 不是对变形链完整性的评定**。

> 注：这里刻意不夸大成结论。它不表示 console 的链路页没用——对"攻击如何从入口到达危险调用"
> 这个问题是真信息；它只是**不**回答本目标的第二问。

## 四、两端对照（每一行都是一个可复核的事实）

| 事实 | agent 侧 | console 侧 | 复核方式 |
| --- | --- | --- | --- |
| 上报载荷上限 | `MAX_BATCH_FINDINGS=500` / `MAX_BATCH_BYTES=4MB`（`CollectorRemote.java:45-60`） | `FINDING_COLUMNS` 正好 39 列（`IngestWriter.java:58`），插入语句 `:298` | 两侧常量 + psql `information_schema` |
| 在线期是否送达 | `flushRemote()` 2xx 即出队（`CollectorPlugin.java:798`） | 行数 1、指纹一次 | `readings.txt` 的 rows=1 |
| finding 字段 | 16（`CollectorPlugin.java:512-538`） | 19 字段 record（`FindingReport.java:19-42`） | `wire-shape.txt`、payload 原文 |
| 变形链字段 | 只写 `flows.jsonl`（`StoreEngine.java:947-975`） | 无列、payload 无 | `wire-shape.txt` + psql 列名 |
| console 的链路视图 | — | 由 `full_stack` 重构（`PropagationMapper.java:9,44`） | `propagation.json` 实际响应 |
| 关联键 | finding 带 `traceId`/`spanId`；本地 flow 行**都不带**，只有 `trace` 字段 = 类名 | 拿不到（`CrossServiceInterceptor.java:32` 把 trace 名写成 `service.<类名>`） | `wire-findings.jsonl` 与 `flows.jsonl` 的第一条 |

最后一行是整件事卡住的根：finding 带着 `traceId`（`2808ea756a6d5338574db9342aa102b6`，32 位十六进制）；链路一行只有"类名"，没有 traceId/spanId，
也没有 sink 断言。断网期"链路被保住"了（文件在），但**"链路跟着 finding 一起上报"这件事从没被实现过**——
这与是否宕机无关。T3 就是要把这条空隙补上：让链路以 `traceId+spanId` 与 sink 调用点为键随 finding
一起进入报文（console 侧要是只读，最多只能证明报文里有了它、console 会丢弃它），T4 再把这几条做成 e2e 断言。

## 五、为什么不能只怪 console（可证的两层）

1. **agent 的报文没有这个字段**：§二的 16 字段是 `json(...)` 的全部输出，不是 console 的地方被删掉的。
2. **console 即便收到也不入库**：它的 record 没有该分量、`json(...)` 重新序列化、表没有该列；三条独立
   证据（`FindingReport.java:19-42`、`IngestWriter.java:625-652`、列名集合 `NONE`）意味着"改 agent 一处
   就能闭环"是假的。所以 T3 的验收里必须同时包含"console 丢弃 + console 最小补丁建议"，不能把锅算在一侧。

## 六、复现与清理

- postgres 默认随脚本退出被删；`KEEP_PG=1 bash scripts/ci/t2-wire-probe.sh` 留库供事后手查
  （容器名打印在读数里）。
- 只监听 `127.0.0.1`：console 自己的 `server.address=127.0.0.1`，代理与 demo 也绑回环。
- 不落任何凭据到产物：`agent-key` 是 mode 600，报告只打印长度与前缀（`len=48 prefix=oiak_…`），
  console 的 bootstrap 密码只存在于首启日志里，脚本只读长度、不转发、不写产物。
- 启发已知边界：代理只改 `findingUrl`，不改 `consoleUrl`；因此这份读数不包含切点拉取/心跳的链路，
  它们的实测在 `2027-01-01-console-outage-recovery-e2e.md` 与 `2027-01-01-hooks-hot-reload-e2e.md`。
