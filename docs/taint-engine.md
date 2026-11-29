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
| `trim` / `strip*` / `toUpperCase`/`toLowerCase` / `replace*` / `String.join` | 是（整结果，无漏报） |
| `StringBuilder`/`StringBuffer` append/insert/delete/replace/setLength/reverse/setCharAt | 是，范围随编辑移动 |
| `toCharArray` / `getChars` / `getBytes` / `new String(char[]/byte[])` | 是（char[] 逐字符，byte[] 对象级） |
| `append(Object)` / `insert(Object)` / `String.valueOf(Object)` | 是，覆盖渲染窗口 |
| 线程手递（ThreadPoolExecutor/ForkJoinPool/schedule/wrap） | 是 |

这一层是"100%"的——没有已知缺口，也不需要产品补。它是 **JDK 内部字符串操作**，由 `taint=true`
的 bootstrap advice 完成。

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

## 四、仍缺的传播能力（按优先级）

| # | 缺口 | 现状 | 补法 |
| --- | --- | --- | --- |
| 1 | ~~字段级传播~~ | **已补**：`targets: [F:name]` 反射读/写字段值；`positions: [F:name]` 作源 | — |
| 2 | **集合遍历传播**（`for (x : taintedList)` 的元素） | 容器元素在写入时已被 `propagate` 污染（整体），取出接上 | 实用上够用；若要精确到迭代器需织 `iterator.next()`，代价大，暂不做 |
| 3 | **反射/JSON 序列化传播** | 应用方法级 propagator 可覆盖（`positions:[P0] targets:[R]`） | 规则即可，无需引擎 |
| 4 | **返回容器的方法**（`List<User> find()`） | propagator `targets:[R]` 对容器整体传播 | 已支持容器 target 的 copyIntoContainer |
| 5 | **跨线程之外的异步边界**（`new Thread`、第三方回调） | 底座 `Taint.wrap`/capture-restore 提供手动手递 | 复用底座，不补 |
| 6 | **字符串以外的对象相等性**（两个 equal 值需区分） | 底座 identity 存储 | 设计如此（与底座一致），不是 bug |

字段级传播已补（本轮）：`F:fieldName` 既可作 propagator 的 target（把源污染写到该字段值），
也可作 source（读 receiver 的该字段值作为污点来源）。这让 DTO/entity 的敏感值落字段这一高频
场景可被规则表达。

剩 2–6 用现有 propagator 规则或复用底座基本可覆盖，不需要新引擎代码。

## 五、结论

- **JDK 传播层 = 复用底座，已达 100%。**
- **方法级/容器级传播 = 本轮新增 propagator，覆盖 mapper/put/add/entity 等实战高频场景。**
- **字段级传播 = 已知缺口，下一轮补（不需要新引擎抽象，只是 propagator target 多一种形态 `F:`）。**

检测规则（source/sink/sanitiser/tag/checker）全部建在这两层之上，规则的有效性因此建立在
"污点真的跟着数据走"之上，而不是靠引擎绕过每个应用方法。
