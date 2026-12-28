# 污点织入缺口清单（JDK 侧，weaver-girl 1.1.0 实测）

> **2026-12-28 版本现状**：本清单的实测矩阵来自底座 `1.1.0`。产品与 CI 现已钉在 `v1.2.0`
> （`v1.2.0` 修了 long 移位织入模板）。下面的命令仍写 `1.1.0` 是当时的复现记录；如需在 1.2.0
> 上复跑，把命令里的 `1.1.0` 换成 `1.2.0` 即可，结论未在本轮重测，故不据此改判。

本文档记录 **底座 weaver-girl 的 JDK advice 在真实 `-javaagent` 启动下没有生效的家族**，以及
可以重复执行的验证方法。产品仓库不改字节码（见 `CLAUDE.md` 第一节），所以这里只做两件事：
**固化证据**、**把缺口钉成守门测试**；修复在底座仓库完成。

> **状态（2026-12-27 更新）**：三个缺口已在底座 `weaver-girl-core` 修复并落地守门测试。
> 修复内容：（1）`TaintInstrumentation` 给第二个 `AgentBuilder` 补了一张等价于 `rawHooked()`
> 的 install-time retransform sweep（`SECOND_BUILDER_TYPES` + `secondBuilderHooked()`）；
> （2）`TaintTransformers.StreamTransformer` 补上 `StreamReadAdvice` / `StreamReadArrayAdvice`。
> 底座守门测试 `weaver-girl-agent/src/test/java/.../e2e/TaintSweepE2ETest.java` 在删掉 sweep 时
> 红、恢复后绿。本文档余下部分是修复前的实测记录，保留作根因凭证。

守门测试：`core/src/test/java/com/github/java/sec/openiast/core/JdkWeavingProbeTest.java`
（子进程起真实 agent 跑矩阵 `core/src/test/resources/weaving-probe/WeavingProbe.java`，
每个 case 与基线比较；基线翻转会让测试红，红时输出完整矩阵）。

```bash
cd open-iast-java-agent
mvn -o -pl core test -Dtest=JdkWeavingProbeTest \
  -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0 \
  -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true
# [INFO] Tests run: 1, Failures: 0, Errors: 0, Skipped: 0
```

## 实测矩阵（2026-12-27，JDK 21.0.12 / Corretto，weaver-girl 1.1.0）

命令骨架（与测试内部完全一致）：

```bash
java -Xbootclasspath/a:$HOME/.m2/.../weaver-girl-api-1.1.0.jar \
     -javaagent:$HOME/.m2/.../weaver-girl-agent-1.1.0.jar=plugins=<runtime-taint 目录>,taint=true \
     -cp classes:$HOME/.m2/.../weaver-girl-api-1.1.0.jar WeavingProbe
```

| case | 结果 | 期望 | 说明 |
| --- | --- | --- | --- |
| `string-substring` / `string-replaceall` / `pattern-matcher-replace` / `string-concat-implicit` | TAINTED | TAINTED | 正常 |
| `chararray-roundtrip` / `getbytes` / `baos-tobytearray` / `base64-roundtrip` / `urldecoder` | TAINTED | TAINTED | 正常 |
| `scanner-token` / `codepoints-foreach-lambda` / `codepoints-foreach-methodref` | TAINTED | TAINTED | 正常 |
| `integer-valueof` / `integer-parseint` | TAINTED | TAINTED | 数字注册正常（输入取自污点文本的切片） |
| `executor-callable-sees-source` / `…-sees-derived` / `executor-runnable-…` | TAINTED | TAINTED | 线程手递正常（任务内可见提交线程的源与派生值） |
| **`codepoints-toarray`** | TAINTED（修复前 CLEAN） | TAINTED | **缺口 1**（已修） |
| **`codepoints-ctor`** | TAINTED（修复前 CLEAN） | TAINTED | **缺口 1 级联**（已修） |
| **`chars-toarray`** | TAINTED（修复前 CLEAN） | TAINTED | **缺口 1**（已修） |
| **`bais-read` / `bais-read-array`** | TAINTED（修复前 CLEAN） | TAINTED | **缺口 2**（已修） |
| **`gzip-inflate-attacker` / `zip-inflate-attacker`** | TAINTED | TAINTED | **攻击面形状**：压缩体本身带标记，读回带污点（缺口 3 读端，已修） |
| `gzip-readback` / `zip-readback` | CLEAN | CLEAN | **写端刻意不织入**：app 自己压缩自己的参数，`GZIPOutputStream` 构造器重写会让 `Deflater.init` 原生指令被 JIT 误编译致 SIGSEGV |

注：`bais-read TRACE count=6` 证明读方法**确实被调用且返回 6 字节**，落下的只是标记。
`executor` 两组在 worker 线程内测（`Taint.isTainted(raw)` / `Taint.isTainted(raw.substring(0,1))`）；
worker 派生值回流到提交线程是 CLEAN，属设计内（请求 scope 随任务结束），不计缺口。

`gzip-readback`/`zip-readback` 与 `*-inflate-attacker` 是同一读路径的两端，用来把「写端取舍」
和「读端是否生效」分开钉住；前者验证我们**不**传播 app 自己压缩的值（避免 `Deflater.init`
SIGSEGV，底座在 `TaintInstrumentation` 挂 `GZIPInputStream` 处的注释有记录），后者验证攻击者
送来的压缩体能读回污点。靶场 `df-gzipDecompressed-*` 使用前者形状（app 压缩自己的参数），
因此它稳定 NO_REPORT 是**设计后果**而非缺陷；真实攻击面形状已由本矩阵覆盖。

## 缺口 1：`String.codePoints()/chars()` 的 `toArray()` 不带标记

- **症状**：`String.codePoints().toArray()` 与 `String.chars().toArray()` 返回的数组 `Taint.isTainted=false`，
  继 `new String(int[],int,int)` 也 false；`Stream` 本身是 TAINTED（`String.codePoints()` 的 advice 生效），
  断在终端 `toArray()`。
- **靶场对应**：`open-iast-taint-bench` 20 条 DIFF 全部同根因 —— `str-ctor-codepoint` 与
  19 条 `mx-ctorCodepoint-*`（sql/command-execution/xss/ssrf/template/ldap/deserialization/
  path-traversal/redirect/hql/xpath/xxe/jndi/nosql/smtp/el/reflection/file-write/redos），
  `recorded=REPORT / actual=NO_REPORT`（`git show HEAD:config/case-golden.json` 里同为 `REPORT`，
  不是工作区 golden 改动造成）。
- **根因证据（三条实验）**：
  1. 手工调 `TaintPropagation.propagateCodePoints(int[], Object)` 之后 `hasAnyMark=true`
     → **advice 逻辑本身可用**，缺的是织入。
  2. agent 安装完成后显式 `inst.retransformClasses(java.util.stream.IntPipeline)`，同一进程内立刻
     变 TAINTED → **是织入时机**，不是 advice 错误。
  3. 在 agent 之前预加载 `IntPipeline`（另一个 premain 先跑一遍 `"x".codePoints().toArray()`）后，
     整个矩阵该条即 TAINTED → **类在 advice builder 装好之前被定义，就不再被织入**。
- **机制**：`TaintInstrumentation.instrumentJdk` 用两个 `AgentBuilder`。第一个（String/StringBuilder/
  ProcessBuilder/…）在 `installOn` 后有 **CONFIRMED retransform 列表**（`rawHooked()` 命中即
  `retransformClasses`）；第二个（IntPipeline/ReferencePipeline/ByteArrayInputStream/
  ByteArrayOutputStream/Number/Pattern/Scanner/zip 流/…）**没有这个列表**，只有 builder 自己的
  lazy 匹配。JDK 这些类几乎总在 agent 安装前（甚至 startup 时）就已被定义，第二 builder 的
  lazy 匹配永远看不到它们；第一 builder 靠显式重转换补上，第二 builder 没有。
  （证据：`ByteArrayInputStream` 的首个加载字节码 `TaintBridge=0`；显式重转换后 `TaintBridge=1`。）
- **修复归属**：底座 `weaver-girl-core`，给第二 builder 补一张与 `rawHooked()` 等价的
  confirm-retransform 列表（覆盖每个目标类及其内部类），并加一条真正起 agent 的集成测试。
- **临时绕过（已实测，不推荐长用）**：产品可以在 `init` 里对自己需要的类做一次显式
  `retransformClasses`（`PluginContext.getInstrumentation()` 可取到句柄），但那是产品在越界改底座
  的字节码，见 `CLAUDE.md` 第一节，只能在底座修复发布前作为过渡。

## 缺口 2：`ByteArrayInputStream.read(byte[])` 不把标记写进调用方的缓冲区

- **症状**：`raw.getBytes()` 是 TAINTED、`ByteArrayOutputStream.write(bytes)` 后的 `toByteArray()`
  也是 TAINTED，但把同一组字节重新灌进 `new ByteArrayInputStream(bytes)` 再 `read(window)` /
  `read(whole)`，缓冲区 `Taint.isTainted=false`。
- **advice 存在**：`TaintTransformers.StreamTransformer` 装的是 `ByteArrayStreamConstructorAdvice`
  （构造器 link）+ `ByteArrayOutputStreamWriteAdvice`（`write(byte[],int,int)`）+
  `ByteArrayOutputStreamToArrayAdvice`（`toByteArray()`）+
  `ByteArrayOutputStreamToStringAdvice`（`toString()`）。**没有 `read(byte[])` 的 advice**；
  `FilterStreamTransformer` 有 `StreamReadAdvice`/`StreamReadArrayAdvice`，但它只挂在
  Buffered/Piped/Filter/GZIP/Zip 那一组类上，`ByteArrayInputStream` 不在这组。
  （2026-12-27 读 `TaintTransformers.java:278-294` 与 `:326-353` 确认。）
- **影响**：`getBytes → ByteArrayInputStream → read(byte[]) → new String(bytes)` 这种“内存里绕一圈”
  的常见写法整段失联；靶场的 `str-byte-roundtrip` 一类用例因此只能靠字符串端兜住。
- **修复归属**：底座 `weaver-girl-core`，`StreamTransformer` 补 `StreamReadAdvice`/`StreamReadArrayAdvice`
  （或把 `ByteArrayInputStream` 也挂上 `FilterStreamTransformer` 并确认不重复织入），同时补
  confirm-retransform。

## 缺口 3：压缩读回（`GZIPInputStream` / `ZipInputStream`）不带标记

- **症状**：`raw.getBytes() → GZIPOutputStream.write → GZIPInputStream.read → readAllBytes` 全链
  CLEAN；`ZipInputStream` 同理。
- **机制**：这两个类在第二 builder 里（`FilterStreamTransformer`），同样没有 confirm-retransform；
  首加载字节码 `TaintBridge=0 / TaintAdvice=0`，显式重转换后行为不变（advice 里有
  `WrapStreamConstructorAdvice` 的 link，但 `read(byte[],int,int)` 的 `StreamReadAdvice` 仍需织入）。
  另外 `GZIPInputStream` 内部用 `InflaterInputStream`（父类）与 `$1` 内部类，重转换必须连带覆盖。
- **修复归属**：底座；与缺口 1 同一张 confirm-retransform 列表可一并解决。

## 已知的、非缺口的异常

| 现象 | 结论 |
| --- | --- |
| `java.lang.Integer` 解析 ± 渲染 | 正常（输入必须是污点文本的切片；常量 `"123"` 不算源） |
| worker 线程派生的值回流到提交线程变 CLEAN | 设计内（请求 scope 随任务结束；见 `KNOWN-ISSUES.md` #3） |
| `new Thread`（未 `Taint.wrap`）的派生值回流 | 同上；base 已有 `ThreadTransformer`，任务内可见源 |
| `lines()` / `Pattern.matcher().replaceAll()` / `String.replaceAll` | 正常 |

## 与靶场 20 条 DIFF 的对应（已归零）

`open-iast-taint-bench` 的 `drive-cases.py` 在 2026-12-27 修复前跑 `3527 cases; 3507 match; 20 differ`，
20 条全部是 `str-ctor-codepoint` + `mx-ctorCodepoint-*` 族，也就是缺口 1 的级联
（`codePoints().toArray()` 无标记 → `new String(int[])` 无源 → 19 个 sink 全部 NO_REPORT）。

修复后（同一份 golden，同一台机器，`--findings target/newrun/findings.jsonl`）：

```
3527 cases; 3527 match their recorded assertion; 0 differ
status: {"GAP": 224, "COVERED": 3299, "INACCURACY": 4}
```

那 20 条从 `NO_REPORT` 翻成 `REPORT`（`COVERED`）。用修复前引擎的实测基线
`/tmp/bench-coverage-baseline.json` 与修复后的报告做逐条 diff，**全 3527 条里只有这 20 条
`actual` 发生变化，方向全部是 NO_REPORT→REPORT，没有任何一条回归**。

注意区分两件事：`matched/differ` 衡量「引擎是否仍等于 golden（本引擎的已校准行为）」，
`GAP/COVERED/INACCURACY` 衡量「引擎距离正确引擎还有多远」。缺口 1 修好后，那 20 条由
`GAP` 变 `COVERED`，所以 `matched` 依然等于 total（golden 是校准记录，两者本来就一致）。
剩余的 224 条 `GAP` 是另一批尚未修的缺口（见 `docs/capability-audit.md`），不在本任务范围内。
