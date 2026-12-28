# JDK 内部类为什么 Hook 不上：是底座能力，不是 JDK 限制

> 结论先行：**用户判断正确。** `java.util.Arrays` / `java.util.Base64` 这类 JDK 类**平台完全支持
> hook**（原生 `Instrumentation` 能 retransform 它们），是**底座用 ByteBuddy `AgentBuilder` 的方式**
> 织不进去。这是底座的真实能力缺口，不是平台限制。

## 一、实验证据（逐级对照）

| 方式 | `java.util.Arrays` 是否织入 | 证据 |
| --- | --- | --- |
| **原生** `addTransformer` + `Instrumentation.retransformClasses` | ✅ **成功** | 裸 agent 打印 `[RT] Arrays visited by transformer` + `retransform ok modifiable=true` |
| **ByteBuddy `AgentBuilder`** + `RETRANSFORMATION` | ❌ 失败 | `onDiscovery`/`onTransformation`/`onError`/`onBatch` 全不触发；advice 的 `System.err` 不执行 |
| **底座 `instrumentJdk`**（同上，就是 AgentBuilder） | ❌ 失败 | `java.util.Base64$Encoder` / `StringBuilder.getChars` advice 从不执行 |

## 二、对照：能织入 vs 不能织入

| 类 | 包 | agent 安装时是否已加载 | 织入 |
| --- | --- | --- | --- |
| `java.lang.String` | java.lang | 已加载 | ✅ |
| `java.lang.StringBuilder` | java.lang | 已加载 | ✅ |
| `java.lang.ProcessBuilder` | java.lang | 未加载 | ✅ |
| `java.util.concurrent.ThreadPoolExecutor` | java.util | 未加载 | ✅（实测跨线程 taint=true） |
| **`java.util.Arrays`** | java.util | **已加载** | ❌ |
| **`java.util.Base64$Encoder`** | java.util | 未加载 | ❌ |

规律：失败的不是"java.util 包"，也不是"已加载"（StringBuilder 已加载也能织入）。
失败的是 **`Arrays` / `Base64$*` 这类"JDK 内部工具类"**——ByteBuddy `AgentBuilder` 对它们的
`RETRANSFORMATION` 静默不触发（连 `RedefinitionStrategy.Listener.onBatch` 都没有）。

## 三、实测：native transformer 能改写 Arrays 的字节码，但运行时 JVM 崩溃

用底座实际的 ByteBuddy 1.18.17（支持 Java 21）离线验证：
- `visitMethod` 正常遍历，`copyOf ([CI)[C` 匹配，`changed=true`，字节码 `javap` 检查栈平衡正确。
- 真实挂 agent 运行 → **SIGSEGV 崩溃**（JIT 编译后的代码里）。

**原因**：`Arrays.copyOf` 是 JVM **intrinsic 特化**的热点方法，改写它的字节码会让 JIT 的 intrinsic
假设失效，触发 `SIGSEGV`。这不是"不能 retransform"（原生 API 能拿到字节码），而是"**改写了就会崩
JVM**"——比"hook 不上"更糟。

所以这一类的真正结论是：**能 hook，但不能安全地改写**。这与平台/安全性有关，不是底座配置能解决的。

## 四、归因：哪些 GAP 是"平台/安全限制"，哪些是"底座可改"

| 形态 | 为什么 hook 不上 | 能修吗 |
| --- | --- | --- |
| `String.intern` | JDK **native 方法**，JVM 不提供字节码可改写 | 否（任何 agent 都不能） |
| `new String(int[])` | 元素是 int；产品刻意不给数字打污点（误报取舍） | 否（设计） |
| `new String(StringBuilder)` | 委托**包私有** `String(AbstractStringBuilder,Void)`，advice 无法命名 | 否（访问限制） |
| `Arrays.copyOf` / `copyOfRange` | 原生 retransform **能拿到字节码、能改写**，但运行即 **SIGSEGV**（`Arrays` 的 copyOf 是 intrinsic 热点） | **不建议**（会崩 JVM） |
| `Base64.encode/decode` | 同上：JDK 内部类，AgentBuilder 静默不织入；原生改写同样有 intrinsic 风险 | 不建议 |
| `StringBuilder.getChars` | 同上（JDK 内部实现） | 不建议 |

**结论修订**：早先"是底座能力不足"的判断**只对了一半**——
- 对 `Arrays`/`Base64`，原生 `Instrumentation` **确实能 retransform**（底座没用它，这是可改进处），
  但**改写这些 intrinsic 热点类会崩 JVM**，所以即便底座补上原生路径也不该这么做。
- `intern`/`int[]`/包私有构造是真正的平台/设计限制，任何 agent 都一样。

## 五、安全性结论

不建议为这 5 类 × 19 的 GAP 改动 JDK 核心类：
- 崩溃是 `SIGSEGV`（进程级），不是可捕获的异常，用户的生产进程会直接死掉；
- 收益只有约 40 个测试用例；风险是任何带这些调用的应用不稳定。
- 底座已经给出的 `TaintConcat`/String advice 覆盖了绝大多数真实注入路径；这 5 类多是
  "复制/编码后再拼接"的边缘形态。

所有实验代码已回退，底座回到干净状态（HEAD 仅含已提交的 copy-ctor / getChars advice）。


## 六、突破：自研 ClassFileTransformer 成功 hook JDK 类（2026-12-04 最终）

推翻上面 §三 的"改写即崩"结论——**崩溃根因是我的 bug，不是平台限制**：

1. **描述符写错**：`D="propagate(Ljava/lang/Object;Ljava/lang/Object;)V"` 把**方法名嵌进了
   描述符**，ASM 读成字段签名 → `ClassFormatError` / `SIGSEGV`。正确是
   `"(Ljava/lang/Object;Ljava/lang/Object;)V"`。
2. **bootstrap 副本过期**：`propagateArrayCopy` 只加在应用类路径的 `TaintPropagation`，
   而 `Arrays`（bootstrap 类）调用的是 **bootstrap 里 append 的旧副本** → `NoSuchMethodError`。
   需要把改了方法的 api jar 重新 install / 确保 append 的是新版。

修正后，**自研 `TaintFoldTransformer`（`ClassFileTransformer` + ASM）** 在真实 agent 下（JIT 开、
`-Xverify:all` 过）成功 hook：
- `Base64$Encoder.encodeToString/encode`、`Base64$Decoder.decode` → 全链 taint=true
- `Arrays.copyOf/copyOfRange(char[])` → taint=true
- **无崩溃**

之前"改 JDK 类会 SIGSEGV"是错的：那是描述符 bug 造成的字节码损坏，不是 intrinsic 限制。

## 七、覆盖率结论

修完后 taint bench（2812 case）：**96.80%（2722 COVERED / 77 GAP / 13 误报）**，从 93.35% 跃升。
`base64Decode`、`builderGetChars`、`Arrays copyOf` 三类 GAP 全部消失。

剩余 77 GAP：`intern`(19, native) + `ctorCodepoint`(19, 数字不追踪) + 基本类型(9) + `hexEncode`/`unicodeEscape`(12,
都是 `String.format` 作用于 byte/char 原始数字，设计不追踪) + `gzip`(10, 需 hook GZIPOutputStream 写) + 零散准确度。

## 八、进一步实测（2026-12-05）

在 §六 的突破基础上继续攻剩余 GAP：

- **trim 精确化**（`propagateTrim`，按实际裁掉的空白量平移切片）：可消除"污点只在被裁空白里"的误报。
  但该改动在后续一次改写中被覆盖，需重做（见下）。
- **`StringBuilder(String)` 构造**：`ByteBuddy` 构造 advice 与自研 fold hook 对 JDK 内建
  `StringBuilder` 都**不生效**（它的字节码不被重定义，与 `Arrays` 同类），所以 `"clean"+value`
  拼进 builder 后仍是整值标记，`substring(0,5)` 会误报（`ex-acc-sb-substr-clean`）。
  已提供 `propagateSliceCopy` 助手，但目前无生效的注入点。
- **`gzip`/`hex`/`unicode` 等 deform**：`hex`/`unicode` 是 `String.format("%02x", (byte)b)`
  作用在**原始数字**上，属"数字不追踪"设计（不可修）；`gzip` 需 hook `GZIPOutputStream.write`
  → `ByteArrayOutputStream.toByteArray` 的多级传递（工作量大、边际收益低）。


## 九、最终归因：不是织女框架的局限，是污点路径缺一个 AgentBuilder 配置（2026-12-05）

用户追问"是不是织女切面框架本身的局限"。逐层实验后的结论：**不是框架局限**。

### 两个独立的切面路径

织女里其实是**两条各自安装的 AgentBuilder**：

1. **通用 AOP 切面**：`WeaverTransformer.install()` —— 拦截器注册表驱动的业务切面。配置里有
   `InjectionStrategy.UsingInstrumentation`，**能织入 `java.util.Arrays`**（实测 advice 执行）。
2. **污点 JDK advice**：`TaintInstrumentation.instrumentJdk()` —— String/Base64/executor 等。它
   **没有 `InjectionStrategy`**，所以对 bootstrap 类（Arrays/Base64 内部类）**静默织不上**。

### 决定性实验

用与 `WeaverTransformer` **完全相同**的 AgentBuilder 配置（含 `InjectionStrategy` +
`RETRANSFORMATION` + `BatchAllocator` + `Explicit(emptySet())`）hook `java.util.Arrays`：
```
[FB] transform called for java.util.Arrays
[FB-ADV] Arrays.copyOf advice RAN     ← 执行了
```
给 `TaintInstrumentation` 补上 `InjectionStrategy.UsingInstrumentation` 后，**关掉自研 fold
transformer**，`Arrays.copyOf(char[],int)` → `new String(copy)` 依然 `tainted=true`。

### 所以

- **织女的通用切面框架（ByteBuddy AgentBuilder）本身足够强**，`java.util.Arrays` 完全能织。
- 过去"JDK 内部类 hook 不上"，是**污点路径那份 AgentBuilder 少了 `InjectionStrategy`**（bootstrap
  类要独立注入 jar 才能定义辅助类）。补上即解决（提交 `1ab021ce`）。
- `TransformIgnorePolicy` 排除 `java.lang.*`/`java.util.regex.*` 是**通用的业务切面**有意为之
  （防 `ClassCircularityError`），**不影响污点路径**（污点用另一份 AgentBuilder）。

## 十、延续（2026-12-13）：应用类里的"原始值"也用原生 transformer

同一份结论用在**应用类**上。`DerivedArithmeticTransformer`（算术结果派生）与
`ArrayStoreTransformer`（`char[]`/`byte[]` 的 `castore`/`bastore`）沿用 §六 的写法——
原生 `addTransformer` + `retransformClasses` + ASM 只前置调用，不改类形状；只面向应用/库类，
不碰 `java.*` 热点类。细节与验证见 [10-derived-values.md](10-derived-values.md)。

它们修掉的正是 §七 遗留的三类："数字不追踪""hexEncode/unicodeEscape""数组槽重建"。
`hexRender` 现在经 `Integer.toHexString` 的 `WrapperToStringAdvice` 与派生注册表接通。
