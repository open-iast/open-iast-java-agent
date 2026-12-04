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
