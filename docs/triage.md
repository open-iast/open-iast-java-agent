# 研判层：在纯污点之上加一个决策模型

## 一、为什么这是突破点

传统 IAST 的判定是**纯污点追踪**：请求输入 → 汇，中间没被净化就报。它回答的是
"数据流存在吗"，而不是"这真的是漏洞吗"。由此带来三个固有短板：

1. **误报多**：`q` 到达 SQL 就报，可这个 SQL 也许本就不接受注入（`WHERE id = ?` 的 id 是数字、
   或值被业务白名单过滤），IAST 看不见。
2. **无利用率判断**：同一条 flow，`argument = "abc"`（无害）与 `argument = "' OR 1=1--"`（真能打）
   在纯 IAST 眼里一样。
3. **无修复建议**：报告只说"这里有问题"，不说"怎么改"。

**研判层（decision model）**在原始 finding 之上再判一次：可利用性、置信度、误报、修复建议。
这是 IAST 产品相对"纯规则扫描"的增量，也是商业化 IAST 的核心卖点（降噪、可运营）。

它有两种实现，正好对应你说的两件事：

| 实现 | 本质 | 类比 |
| --- | --- | --- |
| **启发式决策模型**（`HeuristicTriageModel`） | 确定性规则/信号打分：看 argument 内容（SQL 关键字、`<script>`、`../`、`;`）、源类型、切片位置 | JEV 那类"判别模型"的轻量离线版——不联网、可复现、可审计 |
| **大模型研判**（`LlmTriageModel`） | 把 finding 的上下文（源、汇、值、调用栈、规则）喂给 LLM，让它判可利用性与修复 | 大模型能力接入 |

两者用一个 SPI `TriageModel` 统一，可切换、可组合（LLM 不可用时回退启发式）。

> 打分机制、LLM 传输、JSON 信封、兜底顺序**不在本模块**，而在通用底座
> [`ai`](ai.md)（`SignalRuleEngine` / `LlmDecisionEngine` / `DecisionPipeline` / `LlmClient`）。
> `triage` 只写"IAST 信号规则 + IAST 提示词"，把 finding 映射成通用 subject。下一个 AI 能力
> 也复用它。

## 二、架构（保持"产品层"边界）

```
TaintBridge 的 sink 事件（底座）
        │  （产品插件以 SinkObserver 订阅，和 collector 同一接缝）
        ▼
TriagePlugin（独立插件，可单独放/不放）
   ├─ 采样上下文：argument、slice、source 标签、sink、调用栈首帧（class/method/line）
   ├─ 入队（不阻塞请求线程）
   └─ 后台线程 → TriageModel.evaluate(request) → TriageResult
         └─ 写 open-iast-triage.jsonl（finding + verdict/confidence/rationale/remediation）
```

要点：

- **不碰字节码、不碰底座内部**：只消费 `TaintBridge` 的 sink 事件（和 collector 相同的
  自包含方式，依赖 `weaver-girl-api` + `common`）。
- **不阻塞业务线程**：研判（尤其 LLM 网络调用）在独立 daemon 线程做；请求线程只入队。
- **可退化**：没配 LLM、LLM 报错/超时 → 直接用启发式模型，功能不丢。
- **可关闭**：`triage.enabled=false` 时插件不加载。

## 三、模型 SPI

```java
public interface TriageModel {
  String name();
  TriageResult evaluate(TriageRequest request);   // 可能慢（LLM），在后台线程调用
  boolean available();
}
```

`TriageRequest`：`ruleId/kind/sinkKind/source/argument/slice/className/methodName/line/stack[]`。
`TriageResult`：`verdict ∈ {CONFIRMED, SUSPICIOUS, FALSE_POSITIVE}`、`confidence ∈ [0,1]`、
`exploitable`、`rationale`、`remediation`、`model`。

## 四、启发式决策模型（`HeuristicTriageModel`）

它是 `ai` 模块 `SignalRuleEngine` 的 IAST 适配器：引擎负责打分/阈值/结论，本模块提供"IAST
信号规则"。规则按"漏洞类型 × 值内容 × 源类型 × 切片"打分：

| 信号 | 举例 | 影响 |
| --- | --- | --- |
| 值含该漏洞的典型载荷 | SQL：`' OR `、`UNION `、`--`；XSS：`<script`、`onerror=`；命令：`;`、`|`、`$(`；路径：`../` | 提可利用性、置信度 |
| 值形如纯数字/纯字母 id | `123`、`abc` | 降可利用性（SQL/命令注入几乎打不动） |
| 源是请求参数/头/cookie | `http.parameter:q` | 保持高风险 |
| 切片覆盖整个值 | start=0,end=len | 攻击者控制完整值 → 更危险 |
| sink 是 `sql` 但值里是数字参数化语境 | —— | 降置信（启发式看不到预编译，这条留给 LLM/规则补充） |

产出：`verdict` + `confidence` + `rationale`（列出命中/未命中的信号）+ `remediation`
（按漏洞类型的标准修复：参数化查询、输出编码、命令白名单、`new File(canonical)` 校验…）。

## 五、大模型研判（`LlmTriageModel`）

它是 `ai` 模块 `LlmDecisionEngine` 的 IAST 适配器：传输和解析在 `ai`，本模块给 IAST 提示词。

- **协议**：OpenAI 兼容的 `POST /chat/completions`（Java 8 `HttpURLConnection`，不引入新依赖）。
- **配置**（`plugins.open-iast-triage.*` 或 `-Dweavergirl.plugin.open-iast-triage.*`）：
  `triage.enabled`、`triage.mode`（heuristic|llm|auto）、`triage.endpoint`、`triage.apiKey`、
  `triage.model`、`triage.timeoutMs`、`triage.maxAttempts`（默认 3）、`triage.retryBaseMs`
  （默认 200）、`triage.cacheMax`（默认 1024）、`triage.cacheTtlMs`（默认 10 分钟）。瞬时故障由
  `LlmClient` 指数退避重试；重复出现的同一 finding 命中 `ai` 模块的 `CachingDecisionEngine`，
  不再调 LLM。
- **提示词**：要求模型只输出 JSON（verdict/confidence/exploitable/rationale/remediation），
  给出 finding 的源/汇/值/调用栈/规则描述，要求"以安全工程师视角判断该数据流能否被利用"。
- **健壮性**：超时、非 200、JSON 解析失败 → 抛 `TriageException`，`TriagePipeline` 回退到启发式。
- **隐私**：发送的是"参数值 + 调用点"，不含源码全文；`apiKey` 从配置读，不进日志。

## 六、实现状态与实测

已落地 `triage/` 模块（独立插件 jar，和 collector 一样放进 `plugins/`）：

- `TriagePlugin`（`WeaverPlugin` + `TaintBridge.SinkObserver`）：订阅 sink 事件 → 后台线程研判 →
  写 `open-iast-triage.jsonl`（每行 `{finding, triage}`）。
- `HeuristicTriageModel` + `Payload` + `Remediation`：确定性信号打分。
- `LlmTriageModel`：OpenAI 兼容 chat-completions，纯 `HttpURLConnection`。
- `TriagePipeline`：主模型失败/不可用 → 回退启发式（永远有结论）。

**离线复核（`TriageCli`）**：对已落盘的 findings JSONL 重新研判，不需要挂 agent——用于事后换
模型重判、或在另一台机器上处理扫描结果（第二个使用 `ai` 模块的消费者）。

```bash
java -cp triage/target/open-iast-triage-1.0-SNAPSHOT.jar \
  com.github.java.sec.openiast.triage.cli.TriageCli \
  --findings=target/open-iast-findings.jsonl \
  --out=target/open-iast-triage.jsonl \
  --mode=llm --endpoint=https://api.example.com/v1/chat/completions \
  --api-key=... --model=gpt-4o-mini
```

`--mode=auto`（默认）在有 endpoint/key 时走 LLM，否则启发式；输出与在线插件相同
（`{"finding":...,"triage":...}`）。实测：同一 findings 文件两条重复 SQL，LLM 模式只发 1 次
请求（缓存跨 finding 生效）。

**实测（demo，heuristic 模式）**：

| 请求 | finding | 研判 |
| --- | --- | --- |
| `/greet?name=<script>` | xss | CONFIRMED 0.95 — 修复"HTML 编码 + CSP" |
| `/search?q=1' OR 1=1` | sql | CONFIRMED 0.95 — 修复"参数化查询" |
| `/exec?cmd=id` | command | **FALSE_POSITIVE 0.40** — 纯标量打不动命令注入（降噪） |
| `/order?id=7` | idor | CONFIRMED 1.0 — 修复"每个对象访问都鉴权" |

`/exec?cmd=id` 那条最能说明价值：纯污点 IAST 会报"cmd 参数到 exec，高危"，研判层看出 `id` 是
纯字母无法注入，**降为误报**——这就是相对传统 IAST 的突破。

**类加载器坑（重要）**：`onFinding` 由底座的 bootstrap `TaintBridge` 调用，此时**产品 `common`
类不可见**，直接构造 `TriageRequest` 抛 `NoClassDefFoundError`。两条修法叠加：
1. `onFinding` 只捕获 JDK 类型（`Object[]`），在 drain 线程再构造产品对象；
2. triage 插件 jar **shade 打入 `common`**（drop-in 插件看不到 agent jar 的 `common`，
   见 `CLAUDE.md` 铁律 #2）。collector 没踩坑是因为它只用 `String`/基本类型。

## 七、局限（诚实记录）

- 启发式是**信号打分**，不是 JEV 那种训练出来的图嵌入分类器。要真做分类器需标注语料（下一步）。
- LLM 研判依赖外部服务、有延迟和成本；生产里通常只对高置信候选做 LLM 复核（采样，见 `queue`
  满了丢弃的策略）。
- 研判不改变"有没有 flow"（那是污点引擎的事），只改变"这条 flow 值不值得报、为何、怎么修"。
