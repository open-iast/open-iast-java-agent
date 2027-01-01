# 把变形链挂到 finding：跨插件 seam 与 wire 字段

## 问题

变形链（`KEEP -> TRIM -> CONCAT`）只存在于 core 插件进程内的 store：`StoreEngine` 把每次
sink 落点记成 `Flow`，`Provenance.format(flow.provenance())` 拼成 path 写进
`store.flowFile`。collector 是独立插件 jar（独立类加载器），看不到 core 的 `Flow`；
finding 的 `stackTrace` 是方法帧不是变形链；`flowFile` 的 `trace` 字段只有类名。
于是 console 收到的 finding 永远没有变形链。

## Seam 选择

底座给跨插件协作留了三扇门：`PluginServices`（按 Class 键共享对象）、
`PluginClassLoader` 的 `plugin.exports` + `plugin.depends` 包导出、
`ThreadContext`（bootstrap 共享的线程局部标量袋）。选**包导出**：

- `ThreadContext` 是按「标量上下文」设计的（MDC bridge 只认 traceId/spanId/tenantId），
  用字符串键塞结构化数据在 core 和 collector 之间形成一条无类型约定的暗线；
- `PluginServices` 的键是 `Class`，跨加载器同名的两个 Class 视为不同类型，仍需导出
  （问题原地不动），而且需要一次服务注册/查找的注册表生命周期；
- `plugin.exports` 直接由底座在**所有插件 init 之前** wiring（`PluginLoader:342-344`
  先 `shareExportedPackages(wired)` 再 `loadPlugins`），`PluginClassLoader.loadClass`
  的 exported 分支排在 findClass 之前（`PluginClassLoader` 步骤 3），包内类在被首次
  触碰时就解析到 core jar 的那份，不需要反射，也不会随版本漂移。

代价是治理层面的：core 的 `weaver-girl-plugin.properties` 要声明
`plugin.exports=com.github.java.sec.openiast.api`，collector 要声明
`plugin.depends=open-iast`。底座把「depends 指向一个不存在的插件」判为**不加载**
（`PluginCompatibilityChecker:125-131` 缺失即 incompatible），所以「collector 单独装、
core 不在」会从静默丢链变成按名拒载——这是我们要的失败模式（产品三件套是一起发布的）。

## 数据流

```
BaseFindingListener.onFinding(source, sink, argument, start, end)   [core observer]
  └─ StoreEngine.onBaseFinding(...)
       ├─ Trace.sink(sink, argument) -> Flow（与 flowFile 同一个对象、同一次捕获）
       └─ PropagationChain.record(sink, source, start, end, Provenance.format(flow))
CollectorPlugin.onFinding(same args)                                 [collector observer, 同一次遍历]
  └─ PropagationChain.pathFor(sink, source, start, end)  ← 从 core loader 里读
       └─ json(...) 多一个 "propagationPath" 字段
```

键就是 observer 回调的 `(sink, source, start, end)`：两边拿到的是**同一次 emit 的同一组
参数**，不需要按值重放、不需要 toString、不需要猜参数。值取 `Flow.provenance()`，与
`StoreEngine.report()` 写 `flowFile` 的是同一个 `Provenance.format`，所以两边逐字一致是
构造保证而不是巧合。

Observer 顺序：`TaintBridge.OBSERVERS` 是追加的 `CopyOnWriteArrayList`，core 的
listener 在 core `init` 里注册、collector 在自身 `init` 里注册；`plugin.depends=open-iast`
让底座按依赖层级先 init core（`PluginLoader:819-838` 的分层），于是 core 先写、collector
后读。collector 侧不依赖这个顺序的**正确性**：未命中时字段为 null，代价是丢链不误报。

第一项只有**最后一个**条目：core 写与 collector 读发生在同一次同步 emit 之内，窗口是一
条语句；用单槽 ThreadLocal（键+path）就够，既不会在请求之间串味，也不会随请求增长。
新 trace 开始时和 `StoreEngine.end()` 清除。

`flowFile` 同时补 `traceId`/`spanId`（取 `Tracer.getCurrentSpan()`）：原来那一行的
`trace` 只有类名，session 关闭前的报告无法与 finding 按三元组比对；补上之后
`(traceId, spanId, sink)` 是两边共有的精确键。

## 边界

- 一个 sink 值渲染成新字符串（非 CharSequence 的 toString）：`onBaseFinding` 会给渲染值
  建一个 KEEP-only 的 cell，`flowFile` 当时也记的是同一条 KEEP——两边继续一致，不假装
  比本地报告知道得更多。
- 同一 `(sink,source,start,end)` 在同请求里第二次命中：base 的 `allSourcesReported` 去重
  在 emit 层面已经截住；collector 还有自己的 key 去重，重写只会覆盖同一个键。
- 未装 core（只有底座 + collector 的场景）：collector 因 `plugin.depends` 不被加载，
  这是显式失败；`PropagationChain.pathFor` 在单元测试里单独可测。
- 线程：worker 线程带着继承的 scope 打 sink 时，emit 与该线程的 ThreadLocal 同线程，
  core 写、collector 读仍在一个调用栈上。

## 改动点

| 文件 | 改动 |
| --- | --- |
| `iast-api/.../api/PropagationChain.java` | 新增：单槽 ThreadLocal（sink/source/start/end → path），`record/pathFor/reset` |
| `core/.../StoreEngine.java` | `onBaseFinding` 在 `sink()` 之后写链；`report()` 行加 `traceId`/`spanId`；`end()` 清槽 |
| `agent/src/main/resources/META-INF/weaver-girl-plugin.properties` | `plugin.exports=com.github.java.sec.openiast.api` |
| `collector/src/main/resources/META-INF/weaver-girl-plugin.properties` | `plugin.depends=open-iast` |
| `collector/.../CollectorPlugin.java` | `emitFrames` 取 `pathFor`，`json()` 加 `propagationPath`（缺失为 null） |
| `collector/pom.xml` | 增加 `open-iast-api` 编译依赖（不 shade，运行时由导出 wiring 供给） |
| `scripts/ci/t2-wire-probe.sh` | 反证翻转：`propagationPath` 必须在 wire 上；与 flowFile 的 path 一致；断言 console 未落库 |
| 测试 | `PropagationChainTest`（iast-api）、`StoreEngineTest` 新用例、`CollectorPluginTest` 有链/无链两例、`CollectorIsolationTest`（类加载器铁律断言） |

## 实测：console 对新增字段做了什么（console 仓库只读，未改代码）

agent 侧上线后用 `scripts/ci/t2-wire-probe.sh` 对真实 console 打了一次完整请求，读数在
`target/console-wire-probe/`：

```
witness forwarded 7 batch(es)
finding frames: 3
frame field union (17): argument,className,clientIp,end,entryRoute,line,methodName,
  propagationPath,ruleId,severity,sink,source,spanId,stackTrace,start,timestamp,traceId
chain field on the wire: propagationPath
MATCH sink=sql path='KEEP -> TRIM -> CONCAT -> KEEP'   （三帧各一条）
summary: findings=3 withChain=3 matched=3 mismatched=0 unmatched=0
```

比对方式不理解成「值相同」：脚本按 `(traceId, spanId)` 去 `flows.jsonl` 里找同一请求的行，
再按 `sink` 取该行的 `path`，与 wire 上那一帧的 `propagationPath` 逐字对比——三元组对齐是
构造保证（同一个 `Flow`、同一次 `Provenance.format`），三次全 MATCH 说明这条保证在真实
进程里成立。

`wire-capture.log` 记录的转发结果全部是 `-> console 200`，即 console **接收成功**。但同一个
脚本接着查库给出的是另一句话：

```
console finding rows for this project: 1
DB ruleId=sql-injection sink=sql class=com.example.openiast.demo.Database method=findUser
   line=37 source=http.parameter:q trace=dee534c31cb67e5d05e3132643bee561 span=046743182a0d7cc6
finding columns: id,tenant_id,project_id,agent_id,fingerprint,rule_id,sink,severity,status,
  source,argument,slice_start,slice_end,class_name,method_name,line_number,trace_id,span_id,
  payload,payload_bytes,truncated,first_seen_at,last_seen_at,seen_count,resolved_at,resolved_by,
  created_at,updated_at,service_id,api_id,source_type,source_name,param_name,top_stack,
  bottom_stack,full_stack,http_method,uri,client_ip,language,evidence_grade,reopen_count
chain-named columns in finding: NONE
rows whose payload mentions propagationPath: 0
```

### 机制（三处丢弃，任何一处单独都足以让链路消失）

1. **反序列化时丢**：agent 发的 JSON 里有 `propagationPath`，但 console 的
   `FindingReport` record（`ingest/FindingReport.java:19-42`）没有这个组件，Spring Boot 的
   `FAIL_ON_UNKNOWN_PROPERTIES` 默认 false，多余键被静默忽略。
2. **落库时丢**：`ingest/IngestWriter.java:58-64` 的 `FINDING_COLUMNS` 是固定的 39 列，
   `:307` 的 `VALUES` 是 39 个 `?`，`:341-346` 的 `values.add` 也止于 39 项；
   `finding` 表本身（`db/migration/V1__init.sql:127-161`）也没有链路列。
3. **payload 回写时丢**：`ingest/IngestWriter.java:625-652` 的 `json()` 为了把「已截断的
   argument」写进原样 payload，重新构造了一个 **17 参数**的 `FindingReport`
   （`entryRoute/serviceName` 之后直接收尾）——连 `stackTrace` 和 `clientIp` 都没进 payload。
   所以即使前两处补上，这段不补也仍然查不到链路。

顺带一个可观测后果：`evidenceGrade` 由 `hasStack && hasArgument` 决定
（`IngestWriter.java:611-616`），链路不在其中；本次实测它照样是 `COMPLETE`，视图里
`stages` 的两帧（`VulnerableServlet.service > Database.findUser`）是
`finding/PropagationMapper.java:36-130` **从 `full_stack` 按行切帧重建**的，不是链路的回放。
也就是说 console 今天画的「传播路径」是调用栈的重新表述，变形链（`KEEP -> TRIM -> CONCAT`）
在 console 侧完全不存在。

### 最小补丁建议（console 侧，四个文件 + 一个迁移）

| 位置 | 改动 |
| --- | --- |
| `ingest/FindingReport.java:19-42` | record 末尾（`clientIp` 之后）加 `String propagationPath`；三个兼容构造器（适配 15 参 `:45-51`、17 参 `:54-60`、18 参 `:64-71`）的委派表达式末尾各补一个 `null`，旧调用方不用动 |
| `db/migration/V5__finding_propagation_path.sql` | `ALTER TABLE finding ADD COLUMN propagation_path TEXT;`（`full_stack` 是 16384 clip，链路同样是变长文本） |
| `ingest/IngestWriter.java:58-64` | `FINDING_COLUMNS` 末尾加 `, propagation_path`（39 → 40 列） |
| `ingest/IngestWriter.java:307` | `VALUES` 占位从 39 个补到 40 个 `?`（同一行） |
| `ingest/IngestWriter.java:341-346` | `values.add(row.getPropagationPath())`（`Finding` 实体加字段 + getter/setter） |
| `ingest/IngestWriter.java:380` | upsert 段加 `propagation_path = COALESCE(EXCLUDED.propagation_path, finding.propagation_path)`，与 `full_stack` 同语义：只前进不后退，旧包重放不能清掉新链 |
| `ingest/IngestWriter.java:625-652` | `json()` 改走 record 的全参构造器（或在 17 参构造器上再加一层 18 参的），让 `stackTrace`/`clientIp`/`propagationPath` 一起进 payload |
| `finding/PropagationMapper.java:36-130` | 列里有链路时直接回放（dispatcher 渲染），没有该列时才退回按 `full_stack` 重建；两者不能互相冒充 |

改动只在 console 侧，agent 不需要配合改：`propagationPath` 已经是可选字段，老的
console 忽略它、新的 console 用它。

## 回滚与升级顺序

- 先升 console（上述补丁）再升 agent 是安全的：老 agent 不发该键，新列留空。
- 反过来的顺序就是本次实测的状态：wire 上有、DB 里没有，行为是**有损但不报错**。
  所以 `scripts/ci/t2-wire-probe.sh` 的断言分两段：wire 段必须 PRESENT（agent 的职责），
  console 段当前断言「未落库」——**console 补丁合并后这两行断言要一起翻过来**，
  否则脚本会把「已经补好了」判为失败。

## 风险与回滚

- 回滚点：在 `StoreEngine.onBaseFinding` 去掉 record + collector 去掉字段即可回到 16 字段
  wire；`plugin.depends` 是治理性声明，去掉后回到「静默无链」而不是注入问题。
- 兼容性：console 对未知字段的行为是**接受但丢弃**（Spring Boot 默认
  `FAIL_ON_UNKNOWN_PROPERTIES=false`，`application.yml` 的 jackson 段未覆盖它），所以
  升级 agent 不需要同时升级 console；console 侧的读入见实测记录。
