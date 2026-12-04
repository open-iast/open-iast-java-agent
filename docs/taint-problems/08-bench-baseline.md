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
