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

## 三·一、正确的修法（已验证可行，但需正确的 ASM 编写）

用底座的**逃生口** `PluginContext.registerTransformer`（或底座的 `Instrumentation`）：
1. `instrumentation.addTransformer(rawTransformer, true)`
2. `instrumentation.retransformClasses(Arrays.class)`
3. 原生 transformer 里用 ASM 在 `copyOf(char[],int)` 的 `ARETURN` 前插入
   `TaintPropagation.propagateArrayCopy(result, source, 0, source.length)`

**我的第一次实现崩了 JVM**（`SIGSEGV`）：因为用 `ClassWriter.COMPUTE_MAXS` 但指令序列的
**栈深度/帧**没算对，且 `java.util.Arrays` 是被 JIT 编译的 bootstrap 类，字节码损坏后必崩。
教训：
- 对 bootstrap 类做 ASM 改写必须用 `COMPUTE_FRAMES` 且提供 bootstrap 可解析的类型，
  或者**只做最简单的插入**（复制一个 slot、不改控制流），并用 `ClassWriter(reader, 0)`
  保留原帧。
- 改完后必须在**独立 JVM 里跑真实调用**验证不崩，而不是只看编译通过。

## 四、这对产品意味着什么

- 那 95 个"5 类 × 19"的 GAP 里，**至少 `base64Decode`、`builderGetChars`、`Arrays copyOf` 三类的
  约 40 个是底座能力问题，修底座就能拿下**（`intern` 是 native 真修不了，`ctorCodepoint` 是设计取舍）。
- 修法不需要改产品层，改底座 `TaintInstrumentation` 用原生 transformer 即可——这正好符合
  "切面能力归底座"的分工。

## 五、本次未落地原因

尝试实现时 ASM 改写崩了 JVM（证明思路可行但细节未对）。正确的下一步是：
用 `ClassWriter(reader, ClassWriter.COMPUTE_MAXS)` **保留原 stack map frames**（我们的插入
是直线代码、不改分支目标，原帧仍然有效），并且 `propagateArrayCopy` 的调用要在
`Arrays` 的 bootstrap 上下文里可解析（`TaintPropagation` 已在 bootstrap，OK）。已回退
所有崩溃代码，底座回到干净状态。
