# 2026-12-15 一轮：链路手写用例的引擎修复与 JDK 构造边界

> 目标：用 `open-iast-taint-bench` 的 `ck-*`（178 条链路手写）把污点引擎的传播形状逐条对齐。

## 一、结果（3527 用例，10 条 gzip 因平台 SIGSEGV 跳过，3517 条实跑）

| 指标 | 数值 |
| --- | --- |
| cases | 3517（跳过 10 条 `df-gzipDecompressed-*`） |
| COVERED（实测 == asserted/golden） | 3283 |
| GAP（correct 报、实不报） | 229 |
| INACCURACY（correct 不报、实报） | 5 |

对比上一轮（baseline 2026-12-14：COVERED 3293 / 5 inaccuracy）：**大多数 `ck-*` 由 NO_REPORT 转为 REPORT**（引擎变强），少数几条因下面第五节所列原因出现 reverse。

## 二、本轮修掉的引擎缺陷（按根因）

### 2.1 `resolveVia`：零长度 via 链把 source 投成空

`TaintBridge.resolveVia` 对「`(0,0)` 的整对象 via 链」指向一个**有切片（span>0）的载体**时，走「sliced 中介」分支：

```java
int end = offset + Math.max(child.start, Math.min(child.end, span));  // span == 0 → end == offset
if (start < end) { ... }   // 永不成立 → 整条 range 被丢
```

于是「序列化流 → 字节数组 → 反序列化对象」这类链只剩一个 `(0,0) src=''` 的占位，`sink` 拿不到 source 名。修法：**span==0 时整值继承（`Range(offset, offset, child.source)`）**，并对 source 为空的 child 跳过。

### 2.2 `hasAnyMark` 被「无源占位」骗成假污点

`isTainted` 走 `hasAnyMark`，只看 `vias` 列表非空。一个「载体已消失 / 载体本身无区间」的 via 占位让 `isTainted=true` 但没有任何 source —— 这就是上面 `(0,0) src=''` 的来源，也是「看起来报了、concat 后却丢」的根源。

修法：`hasTaintedVia` 要求 via 链能解析出**真 source**（或载体仍在、哪怕无区间 —— 见 2.5 的边界），否则不算 mark。

### 2.3 `propagateSerialized` 没有把 source 铺到底层 sink

`ObjectOutputStream` 的字节不是留在流里，而是**写穿到它构造时收到的 `OutputStream`**（`ByteArrayOutputStream`、文件、socket）。旧实现只 `setVia(stream, value)`，而 `ByteArrayOutputStream.toByteArray()` 与 `ObjectInputStream` 都只认 sink 上的标。修法：

```java
ArrayList<Object> carriers = TaintBridge.linkedCarriers(stream);   // setVia 前的快照
copyWhole(out, value, 0); TaintBridge.addRanges(stream, out);
TaintBridge.setVia(stream, value);
for (carrier : carriers) { copyWhole + addRanges(carrier); }
```

**快照必须在 `setVia` 之前**：`setVia` 只保留「最后写入的载体」，后一次调用会把构造时记的 sink 链删掉（同一轮实测：加域前后 `linkedCarriers` 从 `[baos]` 变成 `[value]`）。

配套：`ObjectStreamTransformer` 补 `WrapStreamConstructorAdvice`（`ObjectOutputStream/InputStream(InputStream|OutputStream)`），使 sink 与流互相可见。

### 2.4 `propagateWriterWrite` 从 resolve 后的 lookup 读载体，永远是 null

`lookup` 会 `resolveVia`，把 `via` 字段抹掉，`ranges.get(0).via` 恒为 null，于是 writer 写入总是落到「writer 自身」分支，`ByteArrayOutputStream`/`FileWriter` 这些载体永远收不到标。修法：新增 `TaintBridge.linkedCarriers(value)`（不 resolve 的原始载体访问器），`propagateWriterWrite` 用它取 carrier。

### 2.5 流/缓冲的读侧与写侧

- 新增 `StreamReadArrayAdvice`（`InputStream.read(byte[])`，单参数形态，`@Advice.Argument(0)`），补 `read(byte[],int,int)` 之外的单参 read。
- 新增 `StreamWriteAdvice`（`OutputStream.write(byte[]…)`），把写入字节的源经构造链打到被包装的流。
- `BufferedInputStream` / `BufferedOutputStream` / `PipedInputStream` / `PipedOutputStream` / `FilterInputStream` / `FilterOutputStream` 纳入 `FilterStreamTransformer`。
- **`GZIPOutputStream` / `DeflaterOutputStream` 的构造与写不织**：`Deflater.init` 是 JVM 原生 intrinsic，改写其构造会让 JIT miscompile 并 SIGSEGV（实测 `Deflater.init` 崩溃栈，与 docs/09 一致）。压缩的**解压侧**（`InflaterInputStream`）仍织入。

### 2.6 NIO 编解码链

- `BufferWrapAdvice`：`CharBuffer.wrap(CharSequence)` / `ByteBuffer.wrap(byte[])` 把缓冲区链到源，`CharsetEncoder/Decoder` 消费的缓冲区因此带标，`new String(bytes)` 回程后仍带标。

## 三、靶场用例自身的 6 处错误（已修正）

这些 case 的 `expect=REPORT` 在**代码里根本不成立** —— 链路把它当引擎漏报，实测后逐条改正（不是引擎问题）：

| case | 问题 | 修法 |
| --- | --- | --- |
| `ck-collection-sortedThenGet` | `Collections.sort` 后取到 `aaa`/`zzz` 两个干净字面量 | 排序后遍历返回非字面量 |
| `ck-collection-retainAll` | `retainAll("keep")` 把 attacker 值删掉，返回 `keep` | 保留 attacker 值，读取它 |
| `ck-collection-queueDrain` | `addFirst("a"); addFirst(raw); pollFirst()` 把 raw 先弹出 | `addLast` 顺序让 raw 最后弹出 |
| `ck-collection-dequeDescendingIterator` | `descendingIterator` 首元素是 `tail` | 顺序调整让 attacker 值成为首元素 |
| `ck-exception-stackTraceDigest` | handler 恒返回 `""` / `""`（**根本没返回 attacker 数据**） | 改为返回 `caught.getMessage()` |
| `ck-charset-inputStreamReaderCharset` | `readAll` 把字符用 UTF-8 编码再用 UTF-16 解码 → 乱码 | `readAllText` 直接返回字符，不做字节往返 |

## 四、仍然失败的（诚实记录，全部同一根因）

| case | 根因 |
| --- | --- |
| `ck-charset-inputStreamReaderCharset` | `InputStreamReader` 是 **JDK 已加载类**，其构造在本 profile 下织不进（AgentBuilder 对这类已加载 JDK 构造不触发，见 docs/09），`read(char[])` 方法可织但 reader 无载标 |
| `ck-charset-outputStreamWriterCharset` | 同上：`OutputStreamWriter` 构造不可织，`ByteArrayOutputStream` 永远拿不到 writer 的标 |
| `ck-stream-pipeStream` | 写端在**裸 `new Thread`**（无请求 scope、未 `Taint.wrap`），写线程里 `write` 不进 scope |
| `ck-parse-xmlDocumentText` | `DocumentBuilder.parse` → DOM → `getTextContent()` 的新值，需要 DOM 树节点级织入，当前无 |
| `ck-parse-propertiesLoadValue` | `Properties.load(StringReader)` 的 `StringReader` 构造不可织；反射读 `StringReader.str` 被模块系统拒（缺 `--add-opens`），无法取回源串 |
| `ck-collection-*` 之外 `ck-parse-scannerNext/formatterParse` | `Scanner` 构造不可织，反射 `source` 字段同样被模块系统拒 |

**结论**：这是「靶场进程里 JDK 类大多已在 agent 安装前加载」与「ByteBuddy AgentBuilder 对已加载 JDK 构造/部分方法不 retransform」的合力，和 docs/09 记录的 `Base64`/`Arrays` 同一类。要让它们全绿，需要把这些 JDK 类改成**原生 `addTransformer + retransformClasses` + ASM 手写 hook** 的路径（`TaintFoldTransformer` 已为 Base64/Arrays 这么做），这是底座级的下一项工作，不在本轮。

## 五、本轮实测的回归（已定位原因）

| case | 现象 | 原因 |
| --- | --- | --- |
| `ck-parse-scannerNext` / `ck-parse-formatterParse` | REPORT→NO_REPORT | `Scanner` 源靠「无源 via 占位」维持 `isTainted`；2.2 的收紧在靶场（构造不可织）下把占位丢了 |
| `ck-identity-wrapCharBuffer` | REPORT→NO_REPORT | 同上：靶场里 `CharBuffer` 早加载，`wrap` 的 advices 未即时生效，占位是唯一证据 |
| `ck-chain-builder-parse` | REPORT→NO_REPORT | 依赖 `scannerNext` |
| `al-line-reader` | REPORT→NO_REPORT | `BufferedReader(new InputStreamReader(new ByteArrayInputStream(...)))`，`InputStreamReader` 构造不可织 |

处理：`hasAnyMark` 与 `resolveVia` 的「无源占位」**不能一律丢弃** —— 载体仍可达（哪怕载体本身无区间）时，它是 flow 仍存在的证据；载体已收集时才丢。本轮最终版即按此保留兼容（2.5 的边界）。

## 六、验证方式

独立 JVM（`docs/taint-problems/snippets/ChainDiag.java`，复制 `ChainFamilies` 的链路原样）：

```bash
javac -cp weaver-girl-api-1.1.0.jar ChainDiag.java
java -Dweavergirl.taint.derivedArithmetic=true -Dweavergirl.taint.arrayStore=true \
     -Xbootclasspath/a:weaver-girl-api-1.1.0.jar \
     -javaagent:weaver-girl-agent-1.1.0.jar=taint=true -cp . ChainDiag
```

独立 JVM 里除第四节 6 条外全部 `mark=true`（序列化往返、charset 编码、BufferedInputStream、CharBuffer.wrap、`resolveVia` 修复后的整数/字符派生链）。

底座单测：`weaver-girl-api` 116 条、`weaver-girl-core` 46 条污点相关，全绿。
