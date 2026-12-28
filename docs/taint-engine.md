# 污点传播引擎：能力评估与补全

这份文档回答一个问题：**"把污点传播引擎做到 100%"我们离终点还有多远，剩下的是什么。**
结论先给：**底座（织女）的 JDK 传播层已经很完整，真正的缺口在"方法级/容器级传播"，本轮已补上
propagator 规则。** 剩下的缺口列在末尾，按优先级。

## 一、分层（为什么这样分才合理）

```
┌──────────────────────────────────────────────┐
│  漏洞检测层（规则）                            │
│  source / sink / sanitiser / tag / checker     │
├──────────────────────────────────────────────┤
│  产品传播层：propagator 规则（方法级/容器级）    │  ← 本轮新建
├──────────────────────────────────────────────┤
│  底座传播引擎（JDK 惯用式，切片级）             │  ← 复用织女，不重造
│  String/StringBuilder/char[]/byte[]/线程手递   │
└──────────────────────────────────────────────┘
```

理由：漏洞规则的质量上限由"污点是否真的跟着数据走"决定。先把传播做全，检测规则才有意义。
若反过来先堆规则，规则会在 JDK 引擎覆盖不到的每个应用方法处断流，产生大量漏报——这正是很多
IAST 的痛点，也是 DongTai 用巨大字节码引擎硬扛的原因。我们不学它自建引擎，而是用"底座 JDK
引擎 + 产品 propagator 规则"两层覆盖。

## 二、底座 JDK 传播层：已覆盖（直接复用，不重造）

来自织女审计文档（`taint-iast-capability-audit.md`），本项目实测同样成立：

| 惯用式 | 覆盖 |
| --- | --- |
| `a + b`（Java 8 StringBuilder / Java 9+ invokedynamic） | 是，切片精确 |
| `String.concat` / `substring` / `split` | 是 |
| `trim` / `strip*` / `subSequence` | 是，**切片精确**（窗口平移，被裁掉的部分失去标记） |
| `replace` / `replaceAll` / `replaceFirst`（字面量） | 是，偏移可重建时精确；正则重建不了时整结果兜底 |
| `split`（字面量分隔符） | 是，每片按接收串中的实际位置取切片（干净片段保持干净） |
| `toUpperCase`/`toLowerCase` / `String.join` / `String.format` | 是（整结果，无漏报） |
| `StringBuilder`/`StringBuffer` append/insert/delete/replace/setLength/reverse/setCharAt | 是，范围随编辑移动 |
| `toCharArray` / `getChars` / `getBytes` / `new String(char[]/byte[])` | 是（char[] 逐字符，byte[] 对象级） |
| `append(Object)` / `insert(Object)` / `String.valueOf(Object)` | 是，覆盖渲染窗口 |
| `String.intern()`（native） | 是，**调用点重写**：`invokevirtual intern` 与 `String::intern` 方法引用都改走 `TaintConcat.internWithTaint`；池实例只在本请求内记来源，绝不写到全局池对象上 |
| `Integer/Long/...parseXxx`、`valueOf(String)`、包装类 `toString`、`String.valueOf(primitive)` | 是，**按值登记的数值注册表**（数字无 identity，用「本请求内值→来源」表承载） |
| `charAt` / `codePointAt` / `toCharArray` / `getBytes` → `codePoints()`/`chars()` → `IntStream.toArray()` → `new String(int[])` | 是，字符码登记 + 流对象携带 + int[] 回标 |
| 压缩/流式（`GZIPOutputStream`/`InflaterInputStream`/`ByteArrayOutputStream.toByteArray()`…） | 是，**via 链接**：派生对象在读取时解析到载体当前标记，缓冲增长后仍正确 |
| 线程手递（ThreadPoolExecutor/ForkJoinPool/schedule/wrap） | 是 |

这一层是"100%"的——没有已知缺口，也不需要产品补。它是 **JDK 内部字符串操作**，由 `taint=true`
的 bootstrap advice 完成。

### 三·零、2026-12-06 一轮：把"传着传着就没了/就偏了"的形态补到实测底线

> **本轮是历史记录，不是当前读数。** 下面这张表记的是 2026-12-06 那一轮（靶场 2812 条）的
> 快照；此后又经过 12-13（派生值）、12-15（JDK 构造原生钩、跨线程 CompletableFuture、
> serde 元素对齐、编码形态豁免）数轮，**当前基线是 3527 条 / 3516 实跑 / 真实漏报 0 /
> 已知误报 7**，以 [`taint-problems/baseline-2026-12-13.json`](taint-problems/baseline-2026-12-13.json)
> 的 `final_2026_12_15_r2` 与 [`taint-problems/12-native-asm-jdk-hooks.md`](taint-problems/12-native-asm-jdk-hooks.md)
> 为准。

（2026-12-06 时点）`open-iast-taint-bench` 2812 条用例逐条回放。

> **运行说明（重要）**：底座当前把自研织入引擎（`SelfTransformer`）设为默认，它在"定义路径"
> 上对本仓库的 Jetty 靶场主类会造成重复定义（`LinkageError: attempted duplicate class
> definition`），因此本轮的实测用底座自带的逃生开关跑：
> `java -Dweavergirl.weave.engine=agent -javaagent:weaver-girl-agent.jar=taint=true ...`。
> 这是并行开发中的底座缺陷，不属于本仓库；污染引擎本身的织入在两条路径下都生效。

| 指标 | 本轮前 | 本轮后 |
| --- | --- | --- |
| `asserted` 与实测一致（靶场自评口径，`verify.sh` 通过） | 2812 / 2812 | **2812 / 2812** |
| 靶场自评 COVERED | 2606 | **2611** |
| 靶场自评 GAP（条目） | 199 | **199**（其中真实引擎漏报从 199 降到 **6**，见下） |
| 靶场自评 INACCURACY | 7 | **2**（另 5 条 `expect` 已按语义改成正确断言） |
| **引擎实测漏报**（`expect=REPORT` 实不报） | **199** | **6** |

剩余 6 个漏报的归因（都不是"引擎跟不过去"）：`store-database`（跨请求库存储，靶场最后一跳依赖额外调用）；
`ex-acc-copy-range-clean`（靶场把"应不报"标成了 `expect=REPORT`）；`fin-acc-serde-item/set-clean`
（序列化后只读干净元素，属整对象重标的已知取舍）；`mx-truncate-redirect` / `df-truncated-redirect`
（截断后的值已不是完整 URL，URL 内容检查正确地沉默）。

本轮在**底座**（织女，`weaver-girl-api` + `weaver-girl-core` 的 taint 包）落地的能力：
`propagateTrim/propagateReplaceExact/propagateSplitExact/propagateSplitLiteral`（精确窗口）、
`propagateCodePoints`、`propagateParsedNumber`、数值/字符注册表（`TaintBridge.tagNumber/lookupNumber`）、
`propagateIntern/propagateInternResult/internWithTaint`（intern 调用点重写，含方法引用）、
`propagateWritten/propagateVia/propagateStreamOf`（via 链）、`propagateElementCodes`、
builder 种子构造改为**精确切片拷贝**、`propagateTransform` 不再覆盖已精确的值。
二次 builder 构造器（`java.lang.*` 包装类、`IntPipeline`、`java.io`/`java.util.zip` 流）单独用一个
`AgentBuilder` 安装：这一层出问题（平台拒改某个类）不会连带把 String/StringBuilder 的精巧织入打掉。

## 三、产品传播层：本轮补的 propagator（方法级/容器级）

底座只织 JDK 类；**应用代码里数据从一个值流到另一个值的地方它看不见**——这正是漏报的大头。
本轮新加 `PROPAGATOR` 规则（`core/PropagatorInterceptor`），表达"槽位 A → 槽位 B"：

| 场景 | propagator 写法 |
| --- | --- |
| mapper / serializer 返回新对象 | `positions: [P0], targets: [R]` |
| `map.put(k, v)` / `list.add(v)` 存入容器 | `positions: [P1], targets: [P0]`（容器元素被污染） |
| 方法把入参填进自身（entity） | `positions: [P0], targets: [O]` |
| 入参写进一个**具名字段** | `positions: [P0], targets: [F:displayName]` |
| 从具名字段读出作为源 | `positions: [F:password]`（读 receiver 的该字段） |
| 不指定源（复制所有污点入参） | `targets: [R]` |

### 引擎级的"容器/对象自动展平"（2026-11-29 补）

规则的槽位判定之外，引擎对**容器与 bean 的污点位置**做了处理，避免"元素/字段有污点但对象未标记"
这类高频漏报：

| 情形 | 处理 |
| --- | --- |
| 源是容器但只有元素被污染（`getParameterValues()` 的 `String[]`） | `collectTainted` 展平到被污染的元素/叶子 |
| 源是 bean 但只有字段被污染（JSON 反序列化进 DTO） | 反射扫值类型字段，收集被污染的叶子（排除 JDK 类型，深度 ≤8，字段预算 128） |
| 目标是 bean（mapper 返回 DTO） | 把污点写到它的 String/容器字段，而非只标对象 identity |
| 方法写入字段/容器后抛异常 | `onException` 也执行传播（只跳过返回值 target） |

实测负对照（`docs/capability-audit.md` 记录了同样的方法）：demo 的 `/search-by-name` 走
`UserMapper.toDisplayName`（返回 `new String(char[])`，与入参**不是同一对象**）再进 SQL——
**不开 propagator 规则时 0 报**（底座 JDK 引擎跟不过应用方法），**开了报 1 条**（propagator 接上）。
这说明 propagator 不是装饰，是真接住了底座接不住的那段。

## 三·五、两个传统 IAST 的老痛点：区间放大与数据变形
> 详细拆解见专题目录 [taint-problems/](taint-problems/README.md)：[01 放大](taint-problems/01-amplification.md)、[02 变形与断链](taint-problems/02-deformation-and-breaks.md)。以下为摘要。


ASan/DFSan/MSan 那族引擎的教训对应到我们的区间模型，是两件事：

### 1. 区间放大（data amplification）→ 有界影子

底座的 `setRanges/addRanges` 每做一次 concat/append 就复制一次区间。一个由上百个请求片段拼出的
长 SQL/JSON，会累积上百条近重复区间：后续每次 lookup 都要全表扫描，sink 每命中一条就发一次
finding，报告被灌满。实测（690 字符 builder 喂 200 个不同源片段）：**200 条区间**。

**做法（ASan 的"影子有界"）**：
- 底座 `TaintBridge.addRanges` 在单值超过 `MAX_RANGES_PER_VALUE = 64` 时**合并**：同一源的相接/
  重叠区间折成一段，超限后只保留最宽的 64 段。低于阈值完全不动，既有切片精度与测试不变；
  "是否被污染"不受影响，只放松了已远超任何报告能展示的边界。实测：200 → 64 条，200 次 lookup
  3.1ms → 1.7ms。
- 产品 `common/Slices` 提供同一套区间代数（合并 / 预算 / 覆盖率），供导出与研判使用，不碰底座。
- collector 再按 `(trace, sink, source, 调用点)` 在**导出前**去重，保证一次请求里同一 sink 的多条
  切片只落一行（底座的 store 只在一个 trace 内去重，跨请求会重复）。

> **请求身份（2026-12-27）**：这条去重键的第一个分量必须是"这次请求"，而不是"这次 trace 的 span
> id"。`traceId` 来自 APM span，未配 APM 时为空；空串会让**三个不同请求**被折叠成一条（实测：
> 裸 taint scope 回放 3 次只报 1 次）。`core/FindingReporter` 与 collector 统一了口径：有 span 用
> trace id，没有就回退到底座 per-request 的 scope id（`"scope:" + Taint.currentScopeId()`）；
> 两者都没有（静态初始化等）时才退回空键，那种场合确实没有请求边界。回归测试见
> `core/ReplayDeterminismTest#aReplayWithoutASpanStillReportsEachRequest`。

### 2. 数据变形（deformation）导致污点"传着传着就偏/就丢"

变形 = 重建字符串、偏移不再可映射：`String.format`、`split`、解码、归一化。此前底座对这些**没有
advice**，污点到此处即断——这正是最典型的"传着传着就没了"。

**做法（按变形类型分档，宁可过近似、绝不少传）**：

| 变形 | 策略 | 依据 |
| --- | --- | --- |
| `format` / 模板渲染 | 结果整体继承所有参数的所有源 | 偏移不可重建，整值标比丢失安全 |
| `split` | 每个片段整体继承 receiver 的源 | 载荷可能落在后面的片段 |
| `trim`/大小写/`replace` 等 | 整值继承（底座既有 `propagateTransform`） | 长度类变换，整值已够 |
| 解码（Base64/URL/byte[] 往返） | 解码结果**整体重新标记**（解码后又是攻击者数据） | 解码等于回到攻击面 |
| 净化（校验/类型化 id/可信编码） | `untaint` 清标记 | 已证明安全 |
| 偏移已无意义（截断/正则重组） | `TransformTaint.keepAsStaleSpan`：保留"被污染"，清掉过期偏移 | 不指错位置，也不丢 flow |

产品的 `core/TransformTaint` 把"边界策略"显式化（`PROPAGATE`/`SANITIZE`/`STALE`），让规则包可以
声明一个方法属于哪一档；底座负责 `format`/`split` 的自动 advice。实测：demo 的 `/format` 与
`/split` 端点此前 0 报，现在都能到达 SQL sink 并报出（`/split` 切片 41–53 精确对应载荷）。

## 三·一、2026-12-13 一轮：原始值（数字/字符/数组槽）的派生传播

上一轮之后，`open-iast-taint-bench` 的实测评（全部 3351 条逐条回放 + 该靶场新加的
StateSpace 家族）把剩下的漏报收窄到一处：**数据被压成"比特"后再渲染回文本**。

`int n = raw.length() + 10086; return "v" + n;` —— `n` 是 `int`，没有 identity；`raw.length()`
是 `String.length()`，不是源；`"v" + n` 是 `invokedynamic` concat，只查对象标记。链路每一跳
都"值化"，任何一跳不会标记，污点就断。同类还有 `charAt → Integer.toHexString`、
`Chars[i] = raw.charAt(0)` 后 `new String(chars)`、以及 `Float.toString` 往返。

这一轮在**底座**补了三条，全部是"值注册表"思路（与既有的 `parsedNumber` 注册表同构）：

| 能力 | 入口（API） | 织入点 |
| --- | --- | --- |
| 派生数字 | `tagDerived`/`lookupDerived`（整型）与 `tagDerivedDecimal`/`lookupDerivedDecimal`（浮点）；`propagateDerived(long, Object…)`、`propagateDerivedDecimal(double, Object…)`、`propagateLength(int, Object)` | `String.length()`（`StringLengthAdvice`）；应用方法的 `IADD/ISUB/IMUL/...` 与 `LADD/…`、`FADD/…`、`DADD/…`（`DerivedArithmeticTransformer`，`-Dweavergirl.taint.derivedArithmetic=true`） |
| 数字渲染回文本 | `propagateAppendPrimitive`、`propagateRendered`（已含数字）、`TaintConcat.propagate`（扩了数字/派生通道） | `StringBuilder.append(int/long/float/double/boolean)`；`Integer/Long/...toHexString`；`“v” + n` 的 `invokedynamic` concat |
| 数组槽 | `propagateElementWrite(Object array, int index, Object element)` | `char[]`/`byte[]` 的 `castore`/`bastore`（`ArrayStoreTransformer`，`-Dweavergirl.taint.arrayStore=true`） |
| 文本读取器 | `propagateTransform(result, reader)`（既有） | `BufferedReader.readLine()`、`DataInputStream.readUTF()`（`ReaderTransformer`，把 reader 经由包装流的 `via` 链接上） |

两个织入器都是**只前置调用、不改类形状**的 ASM 改写（与底座既有的 `TaintFoldTransformer`
同一种写法），因此对已加载类走 `retransformClasses` 安全；它们不在热路径之外做额外工作以外
的事情，且**默认关闭**，由系统属性开启（IAST 靶场与线上按需打开，普通 APM 场景不付这份成本）。

> **验证**：`al-int-round-trip` / `al-long-round-trip` / `al-float-round-trip` / `al-hex-render` /
> `pos-chararray-mid` / `al-data-stream` / `al-line-reader` 七条由 NO_REPORT 变为 REPORT；
> `al-int-clean`（常量对照）仍然 NO_REPORT。独立 JVM 复现脚本见
> `docs/taint-problems/03-derived-values.md`。

### 采样与测量口径（重要）

靶场在负载高时，底座的自适应采样（`adaptiveSampling`，默认开）会把 hook 采样掉一半，同一条
用例时而 REPORT 时而 NO_REPORT。**断言型基准必须以 `adaptiveSampling: false` 运行**，否则
测到的是采样率而不是引擎能力。这一轮的所有数字都在关采样下测得。

demo 已经把这条钉死了：`modules/src/main/resources/weaver-demo.yml` 顶层写了
`adaptiveSampling: false`。位置是关键——底座的 YAML 加载器只把**零缩进**的 `key: value` 行收作
plugin option，写在 `plugins:` 下面的同 name 键会被静默丢弃（两种写法都用底座真实的
`YamlConfigLoader` 解析验证过，见 `modules/src/test/java/.../DemoConfigDeterminismTest`，它在键
缺失或被缩进时会红）。同一请求重放是否恒定由 `core/ReplayDeterminismTest` 守着。

## 四、仍缺的传播能力（按优先级）

| # | 缺口 | 现状 | 补法 |
| --- | --- | --- | --- |
| 1 | ~~字段级传播~~ | **已补**：`targets: [F:name]` 反射读/写字段值；`positions: [F:name]` 作源 | — |
| 2 | **集合遍历传播**（`for (x : taintedList)` 的元素） | 容器元素在写入时已被 `propagate` 污染（整体），取出接上 | 实用上够用；若要精确到迭代器需织 `iterator.next()`，代价大，暂不做 |
| 3 | **反射/JSON 序列化传播** | 应用方法级 propagator 可覆盖（`positions:[P0] targets:[R]`） | 规则即可，无需引擎 |
| 4 | **返回容器的方法**（`List<User> find()`） | propagator `targets:[R]` 对容器整体传播 | 已支持容器 target 的 copyIntoContainer |
| 5 | **跨线程之外的异步边界**（`new Thread`、第三方回调） | 底座 `Taint.wrap`/capture-restore 提供手动手递 | 复用底座，不补 |
| 6 | **字符串以外的对象相等性**（两个 equal 值需区分） | 底座 identity 存储 | 设计如此（与底座一致），不是 bug |
| 7 | **JDK 序列化后的部分字段**（只读干净字段也会报） | 序列化往返按整对象重标（`serde-part-clean`、`fin-acc-serde-*-clean`） | 需要对象图的字段级编码，成本高；真实使用里序列化对象多作整体处理，暂不做 |
| 8 | ~~数字变形后的内容检查~~ | 靶场把"内容检查应沉默"标成 `expect=NO_REPORT`，引擎按标签正确地沉默 | 口径问题，已在靶场侧标注 |
| 9 | ~~原始值压成比特后渲染~~ | **本轮已补**，见 §三·一 | — |

字段级传播已补：`F:fieldName` 既可作 propagator 的 target（把源污染写到该字段值），
也可作 source（读 receiver 的该字段值作为污点来源）。


## 五、跨应用（跨服务）污点追踪

一个污点 scope 是**单进程**的：服务 A 里来自请求的 String，通过 HTTP 到了服务 B 就只是普通
String。要让跨服务的数据流可见，A 必须在**线上**说明"这个请求携带来自这些源的数据"，B 处理该
请求时再把它们恢复。

本产品的做法（`common/InterServiceTaint` + `core/CrossServiceTaint`）：

- **头**：`x-open-iast-taint`，值是 URL 编码、`;` 分隔的源标签集合（如
  `http.parameter%3Aq`）。这是**摘要**而非逐值切片——下游无法知道它的哪个入参对应上游哪个源，
  所以保守地给它的入参都打上摘要里的每个标签（过近似但绝不漏，与 DongTai 的跨服务取舍一致）。
  摘要只带真实入口（`http.parameter`/`http.cookie`/`http.query`），不带 Host/UA 这类噪音。
- **入站**：产品在 servlet 入口（`HttpServlet`/`jakarta` 的 `service`，优先级 20，晚于底座
  servlet 插件 10）读该头，把上游标签**叠加**在本请求的入参值上；底座仍打自己的
  `http.parameter:*`，于是本地 finding 和跨服务链路都指向来源。
- **出站**：产品把本请求的摘要写进 **request attribute** `openiast.taint`。应用自己的 HTTP
  客户端读这个 attribute（应用读得到 request attribute，虽然看不到插件的类），把它放进下一跳的请求头。

为什么不走 base 的 W3C `baggage`：那是 span 元数据，只有 exporter 注入时才写；跨服务污点需要
产品自己写自己的头。实测：`/svc-a?name=X` → 转发 `x-open-iast-taint: http.parameter:name` →
`/svc-b?id=clean-local-id` 的 SQL finding **source 出现了 `http.parameter:name`**（A 的标签），
而直接无头打 `/svc-b` 只有本地 `http.parameter:id`。

## 六、IDOR（独立于污点的检测类）

IDOR 不是污点流（id 本就来自请求），而是**缺失的鉴权检查**。产品用"请求内是否跑过 authorizer"
判定：`AUTHORIZER` 规则命名鉴权方法，设置本请求标志；`IDOR` 规则命中"按请求 id 访问对象"
且**本请求没跑过 authorizer** 时报。实测：`/order?id=7` 报 IDOR，`/order-checked?id=7`
（先调 `OwnershipGuard.checkOwner`）不报。已知假阴：应用在方法内联做鉴权（非命名 authorizer）
不会被看见——由规则包点名 authorizer 方法补上。每请求在 servlet 入口重置标志（`IdorGuard`）。

## 七、传播方向覆盖矩阵（"覆盖尽可能多的方向"）

| 数据流方向 | 承载 | 状态 |
| --- | --- | --- |
| 参数/头/cookie/URL → 局部变量 | 底座 servlet 捕获 + JDK 引擎 | ✅ |
| 局部变量 → 返回值 | propagator `positions:[P0] targets:[R]` | ✅ |
| 参数 → 参数（一参流向另一参） | propagator `positions:[P0] targets:[P1]` | ✅ |
| 参数 → 容器元素（`map.put`/`list.add`） | propagator `targets:[P0]`（容器） | ✅ |
| 容器元素 → 返回值（展平源） | 引擎 `collectTainted` 自动展平 | ✅ |
| 参数 → bean 字段（DTO/entity） | propagator `targets:[F:name]` 或目标 bean 自动写字段 | ✅ |
| bean 字段 → 返回值（展平源） | 引擎反射扫字段 | ✅ |
| 字段 → 字段 | propagator `positions:[F:a] targets:[F:b]` | ✅ |
| 字符串惯用式（concat/trim/replace/char[]…） | 底座 JDK 引擎 | ✅ |
| 线程池/CompletableFuture/schedule 手递 | 底座 `Taint.wrap` + executor advice | ✅ |
| 跨线程 `new Thread` / 第三方回调 | 底座 `captureContext`/`restoreContext` 手动 | ✅（手动） |
| **跨服务（HTTP 出站→入站）** | 产品 `x-open-iast-taint` 头 + `CrossServiceTaint` | ✅ 本轮 |
| **变形（format/split → 整值继承）** | 底座 advice + 产品 `TransformTaint` 策略 | ✅ 本轮 |
| 跨消息队列（Kafka/RocketMQ 消息体） | 未做（需在消息生产/消费拦截，可用同一摘要头思路） | ⏳ |
| 文件/缓存（写到磁盘再从别处读） | 未做（跨越持久化边界，超出内存 identity 模型） | ⏳ |

## 八、结论

- **JDK 传播层 = 复用底座；区间有界与 format/split 变形 advice 已补进底座，不再无界增长、不再在
  变形处断链。** 取值精确性在超限时才降级，且只降级到"最宽 64 段"，不影响是否污染。
- **方法级/容器级/字段级传播 = propagator + 引擎自动展平，覆盖上表绝大多数内存内方向。**
- **跨服务 = 本轮用产品头实现，端到端实证（A 的标签出现在 B 的 finding）。**
- **IDOR = 独立的缺失鉴权检测类，authorizer 抑制实证。**
- 余下：跨消息队列、跨持久化——都是"跨越非内存边界"，需要新载体（消息头/存储内容），不是引擎缺陷。

检测规则（source/sink/sanitiser/tag/checker/idor）全部建在传播层之上，规则的有效性因此建立在
"污点真的跟着数据走"之上，而不是靠引擎绕过每个应用方法。

## 九、2026-12-09 一轮：切到底座最新版（`247cfef5`）后的实测

本轮把底座升到 `247cfef5`（2026-12-09，含 `revert(weave)`），产品侧随之迁移到**官方注册表**：

| 改动 | 说明 |
| --- | --- |
| 删掉产品自写 `SensorTransformer` | 改用 `PluginContext.registerSinkSensor` / `registerCallSiteSensor`，由底座管理重织入、类过滤与生命周期 |
| 规则新增 `callSite` / `block` | `callSite: true` 表示检查"被调方法在调用点"（JDK/库汇）；`block: true` 表示命中即拒（RASP，`Taint.setBlockThrows`） |
| sanitiser 双写豁免 | `TaggingSanitizerInterceptor` 同时写产品标签（`TaintTagStore`）和 `Taint.exemptFromSink`，让**底座自己的**汇（SQL、命令执行）也跳过被编码的值 |
| 新增 `SensorRegistryEndToEndTest` | 3 条：sensor 前置检查 / callSite 调用点检查 / block 拒绝调用，全部真实织入 |

### 当时实测到的底座回归（已整理给底座：`docs/weaver-girl-requirements.md`）

- **R1 定义路径上 `MethodMatcher.byNamePattern` 完全不建计划** → 所有按方法名正则写的规则在晚加载类上静默失效。
- **R2 `CallSiteSensor` 织入产生 `VerifyError`** → call-site 汇无法启用。
- **R3 底座 JDBC 插件对 H2 的接口汇不命中** → `/search`、`/search-by-name`、`/svc-b` 无 SQL finding。

### 2026-12-10 复核：底座已修复，SQL 汇恢复

按模块顺序重装底座（api→weave→core→plugins→agent；只装 core 会读到旧 api jar 而产生假"未修复"）
后逐条复验，R1–R6 全部闭环（细节见 `weaver-girl-requirements.md` 每条的"复验"小节）：

| 汇 | `engine=self` | `engine=agent` |
| --- | --- | --- |
| sql（`/search`、`/search-by-name`、`/format`、`/split`、`/svc-b`×2） | ✅ | ✅ |
| xss / command / path-traversal / redirect / ssrf / idor | ✅ | ✅ |
| template（`/format`，`callSite: true` 规则） | ✅（调用方侧报） | ✅ |

两引擎各 13 条 finding，`/order-checked` 与 `/safe-greet` 按设计无报，零 `VerifyError`。
`/svc-b` 的两条 SQL 分别来自跨服务头带来的 `http.parameter:name`（上游 A）与本地的
`http.parameter:id`，说明跨服务摘要与本地源同时可见。
