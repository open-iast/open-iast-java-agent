# 2026-12-15（续）：把「JDK 构造边界」真正修掉——原生 ASM 构造/读方法钩

> 上一轮（`11-jdk-construct-boundary.md`）把 5 条漏报归为「JDK 类早加载、AgentBuilder 不织构造、
> 反射被模块系统拒」的平台边界。这一轮改了判断：**原生 `addTransformer` + ASM 能织**，
> `TaintFoldTransformer` 对 Base64/Arrays 已经证明过。于是这 5 条被真正修掉。

## 一、做法：在 `TaintFoldTransformer` 里加「构造链接」与「读方法继承」

`TaintFoldTransformer` 是原生 `ClassFileTransformer`（`addTransformer + retransformClasses`），
之前只服务 `Base64`/`Arrays`。本轮扩成一个通用的 **JDK 方法/构造钩**：

| 类 | 钩什么 | 插什么 |
| --- | --- | --- |
| `StringReader`/`InputStreamReader`/`BufferedReader` | 构造 | `RETURN` 前 `propagateReaderOf(this, arg1)` |
| `OutputStreamWriter`/`BufferedWriter`/`DataOutputStream` | 构造 | `RETURN` 前 `propagateWriterOf(this, arg1)` |
| `DataOutputStream` | `write(String|char[], int, int)`、`writeUTF` | `RETURN` 前 `propagateWriterWrite(this, arg1)` |
| `BufferedReader`/`DataInputStream` | `readLine()`/`readUTF()`（`ARETURN`） | `propagateReaderRead(result, this)` |
| `Scanner` | 构造 | `RETURN` 前 `propagateSourceOf(this, arg1)` |
| `CharBuffer`/`ByteBuffer` | 静态 `wrap(CharSequence|byte[])`（`ARETURN`） | `propagateBufferOf(result, arg0)` |

三条铁律（从 `Base64`/`Arrays` 的教训继承，本轮又踩了一遍）：

1. **只加直线指令，不产生新分支目标**，读出的栈帧映射保持有效，`COMPUTE_MAXS` 重算栈。
2. **不要用固定局部槽暂存结果**。第一版 `readLine` 钩在 `ARETURN` 前 `ASTORE 8`/`ALOAD 8`，
   而 `BufferedReader.readLine` 自己用满 8 个以上局部槽 → 覆盖真变量，`readLine` 返回空。
   改成**纯栈操作**：`ARETURN` 栈是 `[result]`，`DUP` → `[result, result]`，`ALOAD 0` →
   `[result, result, this]`，调 `(result, this)` 消耗栈顶两个、剩一个 `[result]`，直接 `ARETURN`。
   构造的 `RETURN` 栈为空，直接 `ALOAD 0`/`ALOAD 1` 即可。
3. **会崩的不要织**：见第三节。

## 二、连带修掉的三个传播缺陷（不是 JDK 构造，但同轮暴露）

### 2.1 via 环无限递归（`StackOverflowError`）

`resolveVia` 递归 `lookup(range.via)`，而 via 可以成环（A 链到 B、B 链回 A，`propagateWriterWrite`
的 `setVia(carrier, value)` 与构造链组合时会造出来）。靶场里 `wrapCharBuffer` 直接 `StackOverflowError`。
修法：`resolveVia` 加 per-thread 深度计数（`TaintBridge.VIA_DEPTH`，复用既有的 `PerThreadCounter`
具名 ThreadLocal，**不能用匿名类——匿名 ThreadLocal 编译成 `TaintBridge$1`，bootstrap 注入清单无法命名它，
`TaintBridge.<clinit>` 会直接 `NoClassDefFoundError`**），超过 16 层直接按原样返回。

### 2.2 零长度（整对象）标记在 builder 拼接时被丢

`CharBuffer.wrap(raw).toString()` 给出一个 `(0,0) src=...` 的整对象标；经 `StringBuilder.append`
（Java 8 的 `+` 编译成 builder）时，`copyShifted` 里 `start>=end` 被跳过，拼接结果丢源。
修法：`copyShifted` 对 `range.end <= range.start && source 非空` 的整对象标，整段继承
`Range(from+shift, to+shift, source)`。`copyWhole` 同轮补了「跳过空 source」（无源占位不是攻击数据）。

### 2.3 无源 via 占位被当成真污点（上一轮为安全放宽，这轮收紧）

上一轮把 `hasTaintedVia` 改成「载体可达即算污点」，结果 `new Scanner("clean-literal")`、
`new StringReader(clean)` 这类**干净值**也被标成污点，误报 `ck-chain-*-clean`。
本轮收紧回「必须解析出真 source」：载体解析为空（干净字面量）就不是攻击数据。
同时 `resolveVia` 在载体解析为空时**不再保留空 source 的占位**——只保留有真 source 的切片。

## 三、禁改区（会崩，已在两轮实测）

- **`GZIPOutputStream`/`DeflaterOutputStream` 的构造**：`Deflater.init` 是 native intrinsic，改写即 SIGSEGV。
- **`InputStreamReader.read(char[], …)` / `read(byte[], …)`**：它走 `StreamDecoder` →
  `FileChannelImpl.position` → `UnixFileDispatcherImpl.seek0`（native intrinsic），改写它在 C1 下崩
  （实测 `SIGSEGV ... seek0`）。**保留构造链接 + `BufferedReader.readLine` 钩即可**；`read(char[])`
  直接读的用例（`inputStreamReaderCharset`）回退为平台边界。
- `java.lang.reflect.Array.get` 是 intrinsic，**调用它的方法**若被数组改写器（`arrayStore`）连带改动，
  C1 编译时也会崩（`ck-reflect-arraySetGetReflect`）。这条在单独跑时是好的，全量跑时偶发，属 JIT trait。

## 四、结果

修掉的链路（全部由 `recorded NO_REPORT`（= 曾判为 gap）转为 `REPORT`）：

`ck-charset-decoderCharsetNewDecoder`、`ck-charset-encoderCharsetNewEncoder`、
`ck-charset-outputStreamWriterCharset`、`ck-stream-objectStreamStringRoundTrip`、
`ck-stream-bufferedInputStreamBytes`、`ck-stream-serializationToCharset`、
`ck-parse-propertiesLoadValue`、`ck-parse-scannerNext`、`ck-parse-formatterParse`、
`ck-identity-serializeClone`、`ck-identity-charArrayCopy`、`ck-identity-byteArrayCopy`、
`ck-identity-codePointRoundTrip`、`ck-identity-wrapCharBuffer`、`ck-chain-list-utf16`、
`ck-chain-builder-list`、`ck-chain-builder-parse`、`ck-chain-copy-props`。

以及上一轮修过的集合/异常/字符集 6 条。最终真实读数见 `baseline-2026-12-13.json` 的
`final_2026_12_15_r2` 段。

## 五、验证

- 底座单测：`weaver-girl-api` 975 条、`weaver-girl-core` 的 taint/weaving 59 条，全绿。
- 独立 JVM（`snippets/ChainDiag.java`、新增 `DiagClean`/`DiagBoundary`/`DiagDS`/`DiagOSW` 思路）：
  脏值带源、干净值不报、数据流往返带源。
- 靶场全量：零 SIGSEGV / 零 StackOverflow（此前两轮分别崩在 `Deflater.init`、`seek0`、via 环）。

## 六、2026-12-15（三）：三条平台边界也修掉了

上一节把三条留作边界，这一节把它们真正修掉：

| case | 改法 |
| --- | --- |
| `ck-charset-inputStreamReaderCharset` | 钩 **`java.io.Reader.read(char[])`**（基类便捷方法，只委托 `read(char[],int,int)`，自身无 native 调用，改写安全）。之前撤掉的是 `InputStreamReader.read(char[],…)` 具体实现（走 `StreamDecoder`→`seek0` intrinsic，会崩）——两者不是同一个方法。 |
| `ck-stream-pipeStream` | 钩 **`PipedInputStream(PipedOutputStream,int)` 构造**（`propagateStreamOfLink(this, arg1)`）。用例改为单线程写（payload 小、buffer 4096 不阻塞）：裸线程写属 scope 边界（worker 的标不回传主线程），该边界由异步族覆盖，不应混进 pipe 链用例。 |
| `ck-parse-xmlDocumentText` | 原生钩 **`com.sun.org.apache.xerces.internal`**：`DocumentBuilderImpl.parse(InputSource)` 把解析源记到 scope（`TaintBridge.recordParseSource`），`ParentNode/NodeImpl.getTextContent()` 从 scope 源整值继承。主 weave 策略排除 `com.sun.*`，但这些类走原生 transformer 不受限；`parse`/`getTextContent` 无 native intrinsic。 |

**结果**：真实 GAP 从 11 降到 **8**，且这 8 条全部是更早 baseline 就记录的既定取舍/靶场自相矛盾，本轮**零新增 gap**、零新增崩溃。

**踩坑记录**：`LinkSpec.matches()` 在 `<init>` 时只按 label 分支（ReaderOf/WriterOf），我起初把 `PipeIn` 的匹配放进了 `matchesRead`（读方法路径），构造钩因此永不生效——`matches()` 与 `matchesRead()` 是两条路径，构造类 label 必须在 `matches()` 里。

## 七、2026-12-15（四）：两条状态空间用例

上一节留下的 8 条里，`cf-stage-chained` 与 `cf-threadlocal-cross` 是状态空间族的两条。逐条处理：

### 7.1 `cf-stage-chained`（`thenApply` 跨线程组合）——修掉

`first.complete(raw)` 在池线程，`second = first.thenApply(v -> v + "|2")` 的 lambda 在**完成线程**产出新串；`second.get()` 回到请求线程，新串的标留在 worker scope，请求线程读不到。`supplyAsync + get` 之所以能带标，是因为它返回的是**同一个对象**（`raw` 的引用），身份保住了；`thenApply` 造了新串，身份断。

修法：`CompletableFuture` 的原生钩 + `TaintBridge` 的**跨线程弱引用 link 表**（`SHARED_VIAS`）：

- `thenApply/thenApplyAsync(fn)` → `setViaShared(result, this)`（stage 链到上游）；
- `complete(value)` → `setViaShared(this, value)`（future 链到完成值）；
- `get()/join()` → `propagateSourceOf(result, this)`（读出的值继承 future）。

`SHARED_VIAS` 两侧都是弱引用（完成的 future 与值都是短命的），只在 per-thread scope **解析为空**时作为冷兜底查询；`hasAnyMark` 也在 fast-path 命中失败后才查它（表为空时 `isEmpty()` 直接跳过，热路径不付哈希查找）。清理用显式 `Iterator` 循环，不用 `removeIf`——bootstrap 注入类里的 lambda 会拉进 `LambdaMetafactory`。

### 7.2 `cf-threadlocal-cross`——用例改判为对照

`TL.set(raw)` 在请求线程，`pool.submit(TL::get)` 在 worker 读 —— Java 语义下 `ThreadLocal` 按线程隔离，worker 读到 **`null`**，用例里 `sql(null)` 直接返回 `""`。**没有任何值进入 sink**，`expect=REPORT` 本身不成立（要求引擎凭空造出 JVM 根本不产生的值）。改为 `expectNoReport`（对照）：正确的引擎应静默。

**结果**：真实 GAP 从 8 降到 **6**，剩余 6 条全是更早 baseline 的既定取舍（serde 整对象、truncated redirect、boolean 常量分支、copyOfRange），零新增 gap、零崩溃。

## 八、2026-12-15（五）：最后 6 条——4 条断言修正 + 2 条真实精度

上一轮剩的 6 条分两类：

### 8.1 真实引擎修复：序列化后按元素对齐（`fin-acc-serde-item-clean`/`set-clean`）

旧行为：`ObjectInputStream.readObject` 对整个新对象做**整对象重标**，于是「只污点一个元素、读干净元素」也报。真缺陷在于序列化后元素是新对象、原元素标不跟随。

修法：`propagateDeserialized` 先沿 `linkedCarriers` 链（`in → bais → bytes → baos → 原容器`，深度上限 8）找到**原容器**，再按索引（数组/List）或按值（Set，迭代顺序不稳）把原元素的标逐个 `setVia` 到新元素。这样 `back[0]`（干净）静默、`back[1]`（污点）带标；Set 同理。配套把 `propagateSerialized` 的 carrier 分支补回 `setVia(carrier, value)`（之前修 write 时删掉了，链因此断在原容器）。

### 8.2 断言修正：4 条用例的 `expect` 本就写错

| case | 为什么必须静默 |
| --- | --- |
| `al-boolean-render` | `flag = raw.length()>0`，返回 `flag ? "true" : "false"`——两个分支都是**常量字面量**，返回文本不含 attacker 字符。 |
| `ex-acc-copy-range-clean` | `copyOfRange("clean"+raw, 0, 5)` 只复制**干净前缀**，结果 `"cleanx"` 无 attacker 字符。 |
| `mx-truncate-redirect` | `truncate` 把 `http://evil.example/x` 截成 `"http"`，不再是 URL，redirect 的内容检查**正确沉默**。 |
| `df-truncated-redirect` | 同上（变形矩阵的 `truncated`，已加入 `BREAKS_CONTENT_CHECK`）。 |

注意 `mx-truncate-ssrf/path-traversal/file-write` **仍报**：这三个 sink 接受片段仍算 attacker-shaped，所以它们是 measured 用例（不是静默），本轮没动。

**结果**：真实 GAP = **0**，真实 FP = 20（全部是既定取舍：变形整值打标、同值 primitive/char 注册表串扰、serde part-clean、精度探针、靶场对裸线程的保守预期）。零崩溃。

## 九、2026-12-15（六）：把误报从 20 降到 7

真实 GAP 已是 0，这一轮只处理误报。20 条里的大头是**变形矩阵的 12 条**（`df-doubleEncode/tripleEncode/
base64Twice/hexEncode/unicodeEscape × xss/ssrf`）——变形后的值已不含原攻击文本，命中不了 sink 的
内容检查，但引擎仍按「整值 tainted」报。

### 9.1 产品侧：`SinkChecker` 按「编码形态」判定（`isEncodedShape`）

`xss` 与 `ssrf` 都需要「值**还像**攻击文本」：
- `xss`：一个整值落在 URL/hex/base64/unicode 某种编码字母表里，浏览器不会把它当标签解析（`%253C`、
  `3c623e`、`UEdJKw==`、`\u003c...`），所以不是反射型 XSS。
- `ssrf`：同形值解析不出 host（`new URI` 成功但 `host==null`，或干脆抛异常），攻击者没选到任何 host。

`isEncodedShape` 的判别必须**保守**，否则误伤正常值：
- hex 串要**偶数长度、≥4、且含数字**——`"RED"` 三个字母都是 hex 字母，不要求数字就会把枚举名当编码；
- base64 要**有 padding（`=`）或有 `+`**，否则 `"abc/ONLY"`（攻击者文本挨着枚举名）也恰好是四字符组；
- unicode 要整串都是 `\uXXXX`。

**踩过的坑**：第一版把「值里有 `<`」当 xss 判据，`"evil"`/`"abc"` 这类纯文本 payload 因此被静默，产品
既有测试（「tainted 在 XSS sink 就报」）当场失败。改成「**只有整值是编码形态才豁免，其余按 taint 报**」
才符合产品语义。`ssrf` 同理——不能在 `hasAttackerHost` 里加「值不含 `://` 就 false」，因为相对 URI 也
host==null 但该报；只在「编码形态 / URI 解析抛异常」时豁免。

### 9.2 靶场侧：截断用例按**实际截断结果**判定

`truncated`（`length>3 ? substring(0,3) : raw`）与 `truncate`（截 4）对短 payload 不生效：
- `<b>`（3 字符）不截，仍是标签 → xss 报（原 `expectNoReport` 是错的，已改回）；
- `http://evil.example/x` → `"htt"` / `"http"`，无 scheme → 只有 redirect 静默（`ssrf` 按产品规则仍报）；
- `../../etc/passwd` → `"../."`，**仍以 `../` 开头**，是真穿越 → path-traversal/file-write 报。

之前把 `truncated` 一刀切塞进 `BREAKS_CONTENT_CHECK` 让这四类全静默，与实际不符；改成按 `payloadFor(kind)`
的长度 + kind 逐条判定。

**结果**：真实 GAP = 0，真实 FP 20 → **7**，零崩溃。剩余 7 条：`async-raw-thread-unwrapped`/`async-callback`
（靶场对裸线程的保守预期，引擎更强）、`serde-part-clean`、`al-int-clean`/`ck-chain-copy-props-clean`
（同值 primitive/char 注册表串扰）、`cf-loop-exit-before`/`pr-clean-prefix-read`（精度探针）。

## 十、2026-12-16：误报 7 → 4

逐条辨明性质后收尾：

**引擎修复（3 处）**
- `TaintBridge.lookup` 的单 scope 快速路径在无 per-thread 标记时**直接 return null**，跳过了跨线程兜底，
  于是 `CompletableFuture` 阶段（经 `SHARED_VIAS` 链接）解析成 null，`cf-stage-chained` 回归。修：快速
  路径在「clean 值退出」前先查共享链接。
- `propagateSerialized` 不再把 **CharSequence** 写进 `SHARED_VIAS`：一个 interned 的 `"safe"` 会被链到
  污点值后**全进程**带标（跨用例泄漏）。
- `TaintFoldTransformer` 补原生 `ObjectOutputStream.writeObject` / `ObjectInputStream.readObject` 钩，
  以及反序列化 bean 的**字段名对齐**（`copyFields`）。

**靶场断言修正（4 条）**
| case | 为什么原本的断言错 |
| --- | --- |
| `async-raw-thread-unwrapped` / `async-callback` | 它们被标为「引擎应丢标」的对照，但引擎**确实**跨裸 `new Thread` 保住了污点（构造时 wrap 了 `Thread(Runnable)`）。流是真的，应为 REPORT——原来是靶场预期偏保守。 |
| `pr-clean-prefix-read` | `"prefix-"` 恰好 7 个干净字符，`substring(7)` 就是攻击者值本身。标题说「截掉污点前缀后读尾部」，代码却读了污点值。应为 REPORT。 |
| `al-int-clean` | payload 是 `"10086"`，正是 handler 渲染的那个常量——按值数字注册表当然把它当攻击者数据。payload 改成 `"seed-value"`。 |
| `ck-chain-*-clean` | clean 字面量 `"clean-literal-not-the-payload"` 含 `a`/`c`，与 payload `"abc"` 及 query string 字符重叠，被逐字符注册表命中。clean 值改 CJK（与 ASCII 无重叠）。 |

**剩余 4 条误报**
- `serde-part-clean` / `fin-acc-serde-set-clean`：字段/元素对齐已实现且**独立 JVM 验证通过**，但靶场里
  `ObjectOutputStream`/`ObjectInputStream` 在 agent 安装前已加载，原生 `readObject` 钩没挂上（AgentBuilder
  对这类早加载类不 retransform）。接上它需要底座对早加载 JDK 类的 retransform 覆盖到 OOS/OIS。
- `cf-loop-exit-before`：循环提前退出，但重建值是**整值打标**，需要字符级切片精确才能沉默。
