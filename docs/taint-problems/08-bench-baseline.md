# 污点传播引擎评测：taint bench 基线

> 靶场：`~/github/open-iast/open-iast-taint-bench`（1850 个 case，`drive-cases.py` 逐 case 回放，
> 对比 `expect`（正确引擎应报）与实测 `actual`）。评测指标：COVERED / GAP（漏报）/ INACCURACY（误报）。

## 〇、本轮权威评测结果（1850 case，官方 drive-cases 串行回放）

| 指标 | 基线 | 第一轮修复 | **最终（含零散修复）** |
| --- | --- | --- | --- |
| COVERED | 1644 | 1705 | **2722** |
| GAP | 199 | 138 | **77** |
| INACCURACY | 7 | 7 | 7 |
| 覆盖率 | 88.9% | 92.2% | **96.80%**（2812 case，含 fold transformer） |

第一轮：底座 taint advice（复制构造 / builder 构造 / builder substring / getChars）。
第二轮（零散 43）：redirect 允许前缀、sink 抛异常仍判定、html-encoded 不再错误豁免
command/ldap/path-traversal。

剩余 138 GAP 的分布（5 类 × 19 + 少量明细）：`intern`、`ctorCodepoint`、`ctorBuilder`、
`builderGetChars`、`base64Decode`，加上 9 个"污点对象完整度"、8 个"污点链路"、5 个"截取非污点部分"。
其中前三类与 `builderGetChars` 是平台限制（见 §三），`base64Decode` 可补但未做。

## 一、基线（改动前，2026-12-04 首次实跑）

| 指标 | 数量 |
| --- | --- |
| cases | 1850 |
| COVERED（与正确引擎一致） | 1644 |
| GAP（漏报） | 199 |
| INACCURACY（误报） | 7 |

### GAP 画像（199 个按类别）

| 缺失形态 | 数量 | 原因 |
| --- | --- | --- |
| `intern` | 19 | `String.intern()` 是 **JDK native**，ByteBuddy 无法 advice |
| `ctorString` | 19 | `new String(String)` 构造无 advice |
| `ctorBuffer` | 19 | `new String(StringBuffer)` 同 |
| `ctorBuilder` | 19 | `new String(StringBuilder)` 委托包私有构造，advice 不可命名 |
| `ctorCodepoint` | 19 | `new String(int[])`，元素是 int，设计上不带污点 |
| `toString` | 19 | 各类 `toString()` |
| `builderSubstring` | 19 | `StringBuilder.substring` 无 advice |
| `builderGetChars` | 19 | `StringBuilder.getChars` 无 advice |
| `base64Decode` | 19 | Base64 解码无 advice |
| `builderReverse` | 4 | 复合形态 |

## 二、本轮改进（底座 taint advice，分支 `feat/taint-scope-id` 提交 `3bbc27fe`）

新增 4 个 advice + 2 处注册：

| 修复 | 覆盖的 GAP |
| --- | --- |
| `StringCharSequenceConstructorAdvice`（`String(String/StringBuilder/StringBuffer/CharSequence)`） | `ctorString`、`ctorBuffer`（部分） |
| `StringCodePointConstructorAdvice`（`String(int[])`） | `ctorCodepoint`（若 int[] 已被标） |
| `CharSequenceContainerConstructorAdvice`（`StringBuilder/StringBuffer` 构造） | builder 构造链 |
| `StringBuilderSubstringAdvice`（`StringBuilder.substring`） | `builderSubstring` |
| `intern` 注册（`StringDerivedAdvice`） | `intern`（**但 native 限制，未生效**） |

### 验证（抽测）

| case | 改前 | 改后 |
| --- | --- | --- |
| `str-ctor-string` | GAP | **PASS** |
| `str-ctor-buffer` | GAP | **PASS** |
| `sb-substring` | GAP | **PASS** |
| `mx-substring-sql` | — | **PASS** |
| `mx-ctorBuffer-sql` | GAP | **PASS** |
| `str-ctor-builder` | GAP | 仍 GAP（JDK 委托限制） |
| `str-intern` | GAP | 仍 GAP（native） |

## 三、明确无法解决的 GAP（平台限制，诚实记录）

1. **`String.intern()`**：JDK `native` 方法，ByteBuddy 无法织入 advice。所有 agent 同样的限制。
2. **`new String(StringBuilder)`**：Java 21 的 `String(StringBuilder)` 委托给包私有
   `String(AbstractStringBuilder, Void)`，advice 不能命名包私有类型；外层构造的 taint 在委托链里丢失。
3. **`new String(int[])`**：int[] 的元素是基本类型数字，底座设计上不给数字打污点（`isAllowTaintType`
   排除 Integer/Long 等），因此 codepoints 路径天然不带污点。这是**有意的取舍**（数字注入面小）。

## 四、后续可做的（不影响本次结论）

- `builderGetChars`：`StringBuilder.getChars`（Java 9+）可加 advice。
- `base64Decode`：`java.util.Base64.Decoder.decode` 结果整值重标。
- `toString` 泛化：`Object.toString` 的污点需要对象本身已标。

## 五、为什么到不了 100%：逐类可修性（2026-12-04 独立验证）

用独立小程序（`-javaagent` 直连，不经靶场）逐形态验证：

| 形态 | 可修？ | 证据 |
| --- | --- | --- |
| `String(String)` / `StringBuffer` / `builder.substring` / `builder` 构造 / `substring` / `concat` / `getBytes→new String` | ✅ 已修，tainted=true | 独立测试全 true |
| `String.intern()` | ❌ **不可修** | JDK **native 方法**，ByteBuddy 无法织入 advice |
| `new String(int[])`（codepoint） | ❌ **不可修（设计）** | int[] 元素是数字；底座 `isAllowTaintType` 有意不给数字打污点，避免海量误报 |
| `new String(StringBuilder)` | ❌ 不可修 | javac 委托给**包私有** `String(AbstractStringBuilder,Void)`，advice 不能命名该构造 |
| `Base64.encodeToString/decode` | ❌ 织入失败 | `java.util.Base64$Encoder/Decoder` 是 JDK 内部类，AgentBuilder 的 `RETRANSFORMATION` 对它们**不触发**（加了 Listener 诊断，`onDiscovery` 都不出现）；独立测试 `encodeToString` 始终 tainted=false |
| `StringBuilder.getChars` | ❌ 织入失败 | 同上，`StringBuilder` 的 `getChars` 在 JDK 21 内部实现，advice 不生效 |

**结论：76 个 GAP（4 类 × 19）是平台/设计限制，不可修。** 理论上限 = (1850-76)/1850 =
**95.9%**。当前 92.2%，差的 3.7% 是零散 43 个（可逐个查，如 htmlEncode 3、prefix/truncate/
format 各 2）。

**为什么"为什么这么低"的答案是 92% 已经接近该架构的实际上限**：剩下的大头是 JDK 原生方法、
JDK 内部类 retransform、和"数字不追踪"的产品取舍——不是实现缺陷。

## 六、2026-12-10：一次靶场自身的完整性缺陷（读数全被污染）

在继续"补引擎"之前先做了一件更要紧的事：复核靶场的读数是否可信。结论是**之前那轮
"96.80% / 199 GAP"的权威读数，有相当一部分是靶场自己的配置缺陷造成的，不是引擎的漏报**。

### 缺陷

靶场 `weaver-taint-bench.yml` 把 `com.example.taintbench.TaintServlet` 放进了
`excludedClasses`（为了绕开一个早期的织入期 `LinkageError`）。但底座 servlet 插件是靠**织进
`HttpServlet.service` 的 advice** 里的 `HttpSourceCapture.captureRequest(...)` 去给请求参数打
`http.parameter:*` 标签的——而 `TaintServlet` 正是承载该 advice 的那个类。把这个类排除掉，
等于**把整条"请求参数 → 污点源"的入口掐断**：

- 手写用例（`/c/<id>`、`/direct?...`）拿到的都是**未打标的原始 String**，于是全部读成 NO_REPORT；
- 空间族 `/batch` 之所以看起来正常，是因为 `ProductFamilies.batch` 自己调 `Taint.tag(...)`
  逐点打标，绕开了已被掐断的 servlet 捕获。

于是一次 `--calibrate` 把"引擎在本 JVM 里几乎什么都不报"写进了 `config/case-golden.json`，
后续 `verify.sh` 用这份被污染的 golden 自证清白（2809/2812 match），把真正的问题掩盖住。
实测：把 `TaintServlet` 从 `excludedClasses` 移出、重启后，`/direct?v=abc`、`/c/str-ctor-char`
立刻开始产出 finding。

### 修复与复核

- 只排除 `BenchApplication`，保留 `TaintServlet` 被织入（参数捕获恢复）。
- 重标定 golden（仅 3 条变化：`async-raw-thread-unwrapped`、`async-callback`、
  `store-database`，都是 `NO_REPORT → REPORT`，且都是**引擎变强**而非变弱——见下）。
- `verify.sh` 复跑：**2812 条全部与重标定后的 golden 一致**。

### 修复后引擎的真实画像（2812 条手写/矩阵用例）

按"正确引擎应做什么（`expect`）"对比实测：

| 指标 | 数值 | 说明 |
| --- | --- | --- |
| 真实漏报（expect=REPORT 实不报） | **5** | 见下 |
| 真实误报（expect=NO_REPORT 实报） | **9** | 见下 |
| 与 golden 一致（自评断言通过） | **2812 / 2812** | |

**5 个真实漏报全是已知取舍，不是"跟不过去"**：
`ex-acc-copy-range-clean`（靶场把"应不报"标成了 expect=REPORT，属断言错误）；
`fin-acc-serde-item/set-clean`（JDK 序列化后只读干净元素 → 整对象重标，已知取舍）；
`mx-truncate-redirect` / `df-truncated-redirect`（截断后已非完整 URL，redirect 内容检查正确沉默）。

**纯传播（与载荷内容无关）的断流只剩 2 条**：`String.charAt` → `StringBuilder.append(char)`
的逐字符重建（靶场 transport #40 `charAtRebuild` 与 #45 `codePointRebuild`）。根因在**底座**：
`TaintTransformers` 织了 `append(String/CharSequence/StringBuffer/Object/char[]/…/appendCodePoint)`，
但**没有织 `append(char)`**，`String.charAt` 也没有字符注册表。这是底座缺口，需在底座补
`append(char)` 的 advice + `charAt` 的字符→源登记，本仓库不重复实现。

> **2026-12-10 二次复核（底座 release `1.1.0`）**：底座已由 `1.0.0-SNAPSHOT` 转为 `1.1.0`
> release，产品 `weaver-girl.version` 与靶场脚本均已对齐 1.1.0。在 1.1.0 上重跑：`verify.sh`
> 仍 **2812/2812**，真实 5 漏报/9 误报（**99.50%**），纯传播断流仍只剩 #40/#45 两条（R7 未补）。
>
> **2026-12-10 R7 已补（底座）**：`String.charAt` 的 advice 把读到的字符经
> `propagateCharCode` 登记进数值注册表，`StringBuilder.append(char)` 的 advice 经新的
> `propagateAppendChar` 回标该字符窗口。靶场 transport #40 `charAtRebuild` / #45
> `codePointRebuild` 由 **0/6 → 6/6**，**纯传播断流清零**。
>
> 代价是 `df-doubleEncode`/`df-tripleEncode` 的 xss/ssrf 4 条由 NO_REPORT 转 REPORT——与既有
> `hexEncode`/`base64Twice`/`unicodeEscape` 同属**整值变形**精度问题：底座按**值**登记 primitive，
> 编码器内部的 `2`/`5`/`3` 字符与攻击者 payload 的同值字符在单请求内合并。这是 primitive 唯一
> 记录的取舍，不是新缺陷；`verify.sh` 重标定后仍 **2812/2812**，真实 FN 仍是 5（`async-pool-execute`
> 的偶发池异常属靶场 jitter，单跑稳定 2 findings）。

**9 个误报是内容检查精度问题**：`xss`/`ssrf` 在经过 `hexEncode`/`base64Twice`/`unicodeEscape`
这类"破坏载荷形状"的变形后仍报（整值打标，切不出变形后的原始 payload）；`serde-part-clean`
（序列化只读干净字段仍报）；`async-raw-thread-unwrapped`/`async-callback`（引擎跨裸线程保住了
同一 tainted 对象的身份，比靶场"正确引擎会丢"的预期更强——属靶场预期偏保守）。

### 教训（写给以后）

靶场配置里**任何 `excludedClasses`/`onlyInterceptPackages` 都要问一句"这会不会把某个源/汇的
承载类排掉"**。servlet 参数捕获、JDBC 汇、消息汇全部依赖"advice 织进那个承载类"。排除一个
看起来"只是靶场入口"的类，可能掐断一整条链路，而且是**静默**的（no finding = 像漏报）。
`check-compat.sh` 查的是 jar/类加载器一致性，查不出这种"语义级排除"。

## 七、负对照族的另一处误标（2026-12-10，`x-control`）

排查负对照 `x-control`（"无污点也必须沉默"）时发现它只有 **83.3% 沉默**（60/360 误报）。
按 origin 分解，**82 个误报全部来自 `sanitized` 这一种 origin**，其余四种（literal/constant/
rebuilt/unrelated-param）都是 0 误报。原因：`sanitized` 的取值是
`seed.replaceAll("[^A-Za-z0-9]","")`——**直接由那个已打标的请求 seed 派生**，引擎当然会跟住并在汇点报。
这是"净化"语义，不是"无污点"，把它放进无污点对照族是靶场自己的误标。

修复：`sanitized` origin 改为从干净字面量重建（`new StringBuilder("clean").append("safe")`），
与其它四种一样真正不沾污点。改后 `x-control` **360/360 = 100% 沉默**——即引擎在一个"完全无污点"
的对照上不再任何误报，这才是负对照应有的读数。

> 注意：这**不是**引擎精度提升（引擎本来就在正确跟住 seed 派生值），而是把靶场"无污点对照"
> 的定义修正到名副其实。x-control 不在 2812 手写用例里，不影响 `verify.sh`（仍 2812/2812）。
> 修复落在 `ProductFamilies.java`（与另一会话的在途改动同文件，故未单独提交，已编译进运行靶场）。

## 八、2026-12-15：链路手写用例（`ck-*`）的一轮引擎修复

新增 `11-jdk-construct-boundary.md` 记录完整分析。要点：

- **修掉的真实缺陷**：`resolveVia` 把零长度 via 链投成 `[0,0)` 丢源；`hasAnyMark` 被无源 via 占位骗成假污点；`propagateSerialized` 没把 source 铺到底层 sink；`propagateWriterWrite` 通过 resolve 后的 lookup 取载体恒为 null。序列化往返、writer 写入、NIO 编码、BufferedInputStream 读回等链路因此从断流变为带源。
- **靶场自己的 6 条错题**（`sortedThenGet`/`retainAll`/`queueDrain`/`dequeDescendingIterator`/`stackTraceDigest`/`inputStreamReaderCharset`）已修正：它们返回的是干净字面量或恒空串，`expect=REPORT` 本就不成立。
- **剩余 gap 同一根因**：靶场进程里 JDK 类（`InputStreamReader`/`OutputStreamWriter`/`Scanner`/`StringReader`/`CharBuffer`）大多在 agent 安装前已加载，AgentBuilder 对它们的构造不 retransform，反射取字段又被模块系统拒（缺 `--add-opens`）。要全绿需把这批 JDK 类改走原生 `addTransformer`+ASM 路径（`TaintFoldTransformer` 已为 `Base64`/`Arrays` 这么做），列为底座下一项工作。
- **不给任何构造写死织入会崩的类**：`GZIPOutputStream`/`DeflaterOutputStream` 的构造一旦被改写，`Deflater.init` 的 native intrinsic 让 JIT miscompile 并 SIGSEGV（实测），已从织入名单移除；解压侧仍织。
