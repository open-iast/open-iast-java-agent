# `ai` 模块：所有 AI 能力共用的底座

`ai` 是**通用的 AI 判定底座**，不包含任何 IAST 知识。它提供两样东西，后续所有 AI 能力
（研判、修复建议生成、规则生成、误报归因……）都在这之上构建：

1. **通用大语言模型客户端**（`ai/llm`）——跟厂商无关的 OpenAI 兼容 chat-completions 调用。
2. **JEV 式判定引擎**（`ai/decision`）——可插拔的确定性信号规则 + LLM 模型，按序尝试。

这一层刻意不认识 "IAST / source / sink / finding"：它只知道 "一个 subject 被若干信号打分 /
被模型判断"。业务知识留在上层（例如 `triage` 模块）。

## 一、包结构

```
ai/
  llm/
    LlmClient        OpenAI 兼容 POST /chat/completions 客户端（HttpURLConnection，Java 8）
    LlmException     超时 / 非 2xx / 解析失败（带 isRetryable），供上层回退到确定性路径
  json/
    Json             无依赖 JSON 读取（object/array/string/number/bool/null + 宽松取首个对象）
    JsonException    模型回复不是合法 JSON
  decision/
    Subject          判定对象：id / category / description / payload / signals(Map)
    Verdict          CONFIRMED / SUSPICIOUS / FALSE_POSITIVE
    Decision         结论：verdict / confidence / actionable / rationale / remediation / engine
    DecisionEngine   引擎 SPI：name() / available() / evaluate(Subject)
    SignalRuleEngine 确定性信号打分（权重求和 → 阈值映射到 Verdict）
    DecisionPipeline 按序跑引擎，第一个可判定的胜出，失败/不可用则下一个（末尾放确定性引擎兜底）
    CachingDecisionEngine 任意引擎前的有界 TTL 决策缓存（按 subject 指纹去重）
    llm/
      LlmDecisionEngine  用 LlmClient + 一段 system prompt 产出 Decision
```

**无生产依赖**：只有 JDK（`HttpURLConnection`、`ai/json` 的 JSON 读取），测试用 JUnit 5 +
`com.sun.net.httpserver` 起本地假端点，不引入 HTTP/JSON 库。

## 二、`LlmClient`：换厂商是改配置，不是改代码

```java
LlmClient client = new LlmClient(new LlmClient.Config(
    endpoint,   // 完整的 /chat/completions 地址
    apiKey,
    model,
    timeoutMs));
if (client.available()) {
  String text = client.chat(systemPrompt, userPrompt);   // 只拿模型返回的 content 文本
}
```

它**只负责搬运**：给 system + user，返回 content 字符串。JSON 解析是调用方的事——不同能力要的
字段不同（研判要 verdict，修复建议要 patch），把解析放通用层反而绑死。`endpoint`/`apiKey` 为空
即 `available()==false`，上层据此走确定性路径。

**重试**：`Config(endpoint, apiKey, model, timeoutMs, maxAttempts, retryBaseMs)`。超时/IO 失败、
429、5xx 视为可重试，按指数退避（base 翻倍，封顶 2 s）重试；4xx（坏 key、坏请求）不重试。默认
3 次尝试、200 ms 起。`LlmException.isRetryable()` 让上层能区分"值得再试"与"配置错了"。

## 二·五、`Json`：读模型的结构化回复

模型回复的解析不写在每个能力里：`ai/json/Json` 是一个零依赖 JSON 读取器，支持对象/数组/字符串
（含 `\uXXXX` 转义）/数字/布尔/null，并提供 `parseObjectLoose`（从带 markdown 围栏或前后夹叙的
文本里取出第一个完整对象）和大小写不敏感的 `string/number/bool` 取值。`LlmDecisionEngine` 用它；
后续"修复补丁""规则生成"等能力直接用同一份解析，不再各写一套。

## 三、`SignalRuleEngine`：JEV 那类判别模型的离线版

```java
List<SignalRuleEngine.SignalRule> rules = ...;   // 每条规则对 subject 给一个带符号权重
new SignalRuleEngine(
    name,
    confirmAt,   // 分数 ≥ confirmAt → CONFIRMED
    ... );       // 另含 suspicious 阈值与基线
```

每条 `SignalRule` 返回 `weight(Subject)`（正=更可能是真漏洞，负=更像误报）与 `reason(Subject)`
（命中理由）。引擎把权重求和、夹到 [0,1]、按阈值映射 `Verdict`，并拼出可审计的 rationale。
**确定性、离线、可复现**——这是"永远有结论"的兜底地板。

## 四、`DecisionPipeline`：LLM 优先，确定性兜底

```java
Decision decision = new DecisionPipeline(llmEngine, signalEngine).evaluate(subject);
```

- 第一个 `available()` 且不抛异常的引擎胜出；
- 引擎抛 `DecisionException` 或运行期异常都被跳过（一个引擎的 bug 不能吞掉判定）；
- 末尾放确定性 `SignalRuleEngine`，保证管线总能给出结论。

## 四·五、`CachingDecisionEngine`：AI 判定的去重/省成本

扫描器会在每个请求上看到同一条 finding（同 sink、同值、同调用点）。LLM 判定是整条链路里最贵的
一步，重复判同一 subject 纯属浪费。`CachingDecisionEngine` 是任何 `DecisionEngine` 的装饰器：

```java
DecisionEngine engine = new CachingDecisionEngine(
    new LlmDecisionEngine(client, prompt),
    1024,      // 最多缓存条数（LRU 淘汰）
    600_000);  // TTL 毫秒
```

- 指纹 = subject 的 `id/category/description/payload` + 有序 signals；
- 有界 LRU + TTL，线程安全；
- **失败不缓存**：delegate 抛异常直接透传，不会把一次 LLM 故障钉成答案；
- `name()`/`available()` 透传 delegate，输出里的模型名不变。

## 五、怎么在它上面建新的 AI 能力

以"研判"为例（见 [triage.md](triage.md)），两步即可：

1. **定义业务 subject**：把 finding 的关键字段塞进 `Subject.signals`，`payload`/`category`
   填好；
2. **给知识，不给机制**：写本域的 `SignalRule`（如"SQL 值里有 `' OR` +0.35"）与本域的 system
   prompt（"你是安全工程师，判断这条 IAST finding 能否被利用，只回 JSON"）。

打分逻辑、阈值映射、LLM 传输、JSON 信封、兜底顺序都复用 `ai`，业务模块只写"什么信号算数、
提示词怎么写"。下一个能力（自动修复补丁、规则生成、误报归因）照这个模式落地，不必再碰网络与
打分机制。

### 能力清单（每个 AI 特性插在哪）

| 能力（业务模块） | 如何立在 `ai` 上 |
| --- | --- |
| 在线研判 `open-iast-triage` | `SignalRuleEngine`(IAST 规则) + `LlmDecisionEngine`(IAST prompt) + `CachingDecisionEngine` |
| 离线复核 `TriageCli` | `Json` 读 findings + `LlmClient` + 同一 `TriagePipeline` 与缓存 |
| 修复建议（下一步） | 复用 `LlmClient` + `Json`，prompt 要 "给出最小补丁/代码片段"，解析新字段 |
| 规则/源汇生成（下一步） | 复用 `DecisionEngine`：把"候选方法+上下文"当 subject，输出"是否应作 source/sink" |
| 误报归因（下一步） | 同上，`SignalRuleEngine` 先给确定性候选，LLM 复核 |

差别只在 prompt 与字段映射；传输、缓存、兜底、JSON 解析都不必重写。

## 六、与 `triage` 的关系

`triage` 是 `ai` 的第一个消费者，也是把"通用判定"变回"IAST 知识"的地方：

| 层 | 谁 | 知道什么 |
| --- | --- | --- |
| `ai` | `SignalRuleEngine` / `LlmDecisionEngine` / `DecisionPipeline` | subject、信号、权重、阈值、verdict |
| `triage` | `HeuristicTriageModel` / `LlmTriageModel` | IAST finding 的源/汇/值/切片 → subject，以及 IAST 信号规则和提示词 |

打包上：`ai` 是普通 jar 依赖，**被 `triage` shade 进自己的插件 jar**（drop-in 插件看不到别的
jar 的类，见仓库 `CLAUDE.md` 类加载器铁律 #2）。`ai` 自身不作为插件加载，也不碰字节码。
