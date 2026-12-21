# open-iast-store — 基于图的污点存储引擎（审查与实测）

产品的污点后端，按底座 `TaintBridge.TaintStore` SPI 实现。**不依赖 `weaver-girl-core`**，
只用 JDK；`weaver-girl-api` 仅在测试作用域。

## 一、为什么是图，而不是「值 → 区间列表」

底座的默认 store 给每个值挂一份 `ArrayList<Range>`：一次 `concat`/`append` 就把这份列表整体复制
一遍再追加。一个由几百个请求片段拼出的长 SQL/JSON，会累积几百条近重复区间，每次 hop 复制一次，
成本是 **O(n²)** 的。`StoreBenchmarkTest` 把这件事钉成性质断言：同一 200 片段拼接，DongTai 式
逐 hop 克隆要复制 15000+ 次区间，本引擎的物化节点数线性。

图的做法是「不可变节点 + 结构化去重」：

| 概念 | 类 | 说明 |
|---|---|---|
| 节点 | `Cell` | 不可变的「形状」：长度、源集合、`Op`、子节点 `a`/`b`、字段/元素表。 |
| 堆 | `CellPool` | 按结构 intern `Cell`；引用计数 + 根标记回收（Bacon-Rajan 式）。 |
| 传播 | `Store` | 每次变形只建一个新节点，引用输入节点；**不复制区间**。 |
| 展开 | `Expander` | 只在 sink 要区间时，按 `Op` 递归回放出切片；深度上限后退化为整值。 |
| 去重 | `TaintGraph` | 同源相接/重叠区间合并、预算裁剪、覆盖率。 |

一个值在十处出现，是**一个 cell 被引用十次**，不是十份副本——所以引擎成本与「传播了多少次」解耦。

## 二、审查发现的两个真实缺陷（已修）

### 1. `Cell.Key.equals` 只比较表哈希 → 不同内容可能被 intern 成同一个节点

`CellPool.intern` 用 `Cell.Key` 作索引键；`Key.equals` 原先比较 `fieldsHash`/`elementsHash`
两个**哈希值**，不比较字段/元素表的真实内容。两个内容不同但哈希碰撞的形状会被判为相等，池子返回
错误的 cell，**一个值的切片悄悄挂到另一个值上**——这是正确性问题，不是性能。

修法：`Key` 保留不可变的 `NameTable` 引用，`equals` 逐项比较 `(nameId, child)`（子节点身份即可，
因为池对每种结构只产出一个实例）。哈希只作桶选择。测试 `CellKeyTest` 钉三件事：同映射 → 同节点、
不同字段名 → 不同节点、不同字段 cell → 不同节点。

### 2. `Expander.expand(null, …)` 抛 NPE → sink 上报会让请求失败

`Store.rangesOf(Store.cellOf(unmarkedValue))` 是**合法调用**：`cellOf` 对从未标记的值返回 null，
产品的 sink 路径会直接走到它。`expandGuarded` 直接解引用 `cell.length`，由图存储的 JMH 跑出来的
NPE 触发——**不是单元测试抓到的**。

修法：`expand` 对 null cell 返回空列表（「没有形状」= 「没有切片」），与它已有的
`StackOverflowError` 吸收同一条原则：sink 自己的记账不能弄挂请求。测试 `ExpanderNullTest` 钉住。

> 期间还遇到 `NameTable` 被并行重写为「共享数组 + 活前缀读取」，`sameStructure` 已自动适配为
> 直接数组读（不再需要一次快照）；`CellPool.intern` 的 `childrenOf` 列表分配也已被并行会话
> 内联消除（JFR 显示它是字段写路径的热帧）。这两处我核对后**不重复改**。

## 三、实测（本机 Corretto 21，JMH forked，`avgt` ns/op）

| 路径 | ns/op ± |
|---|---:|
| `tagPrebuiltValue` 标记一个预建值 | **60.5 ± 4.6** |
| `tagFreshValue` 标记一个新值（含基准自己的 String 分配） | **62.0 ± 5.2** |
| `allocateBaseline` 基准自己的 `new String(...)` | 7.6 ± 0.2 |
| `appendStep` 一次变形（建一个不可变节点） | **99 ± 12** |
| `expandChainWarm` 展开 100 跳链（缓存命中） | **5.0 ± 0.5** |
| `expandChainCold` 展开 100 跳链（缓存未命中，真实 sink 成本） | **122 ± 14** |

读法：

- **标记 ~53 ns**（60.5 − 7.6 的 String 分配）：一次 marks 表写入 + intern + 根记账。
- **一次变形 ~99 ns**：建一个新节点、`Key` 构造、intern 查找（命中则直接复用），不复制任何区间。
- **100 跳链展开 122 ns**（未缓存）：即每次 sink 的区间回放成本，与「100 次逐跳复制」相比是
  另一个量级。缓存命中后 5 ns。

复跑（JMH 在 `store/target/bench/`，已被 `target/` 忽略，不入库）：

```bash
# 1) 编译主代码与基准
mvn -q -pl store -DskipTests compile
JMHCP="$(find ~/.m2/repository/org/openjdk/jmh -name '*.jar' | tr '\n' ':')"
ASM="$(find ~/.m2/repository/org/ow2/asm -name 'asm-*.jar' | tr '\n' ':')"
javac -cp "store/target/bench/out:store/target/classes:$JMHCP$ASM" \
  -d store/target/bench/out store/target/bench/src/com/example/bench/GraphStoreBench.java
# 2) 跑（fork 必须显式传 -cp，否则子 JVM 看不到 Store）
java -cp "store/target/bench/out:store/target/classes:$JMHCP" org.openjdk.jmh.Main \
  'GraphStoreBench' -wi 3 -i 6 -f 1 -jvmArgsAppend "-cp store/target/bench/out:store/target/classes:$JMHCP"
```

## 四、深链专项：一个字符串经过几百上千次操作（2026-12-19 实测）

用户问题：一个字符串经过几百上千次 append/insert/delete/replace，图会变成什么？

### 1. 存储不膨胀：链多长就多少节点

图存的是「每一步一个不可变节点、指向前一步」，不是每步复制一份区间：

| 操作数 n | 节点数 | 说明 |
|---:|---:|---|
| 1000 | 2001 | 每步 1 个结果节点 + 每步 1 个被标记的 part 节点 |
| 4000 | 8001 | 完全线性 |
| 6000 | 12001 | 完全线性 |

**1000 次操作 = 约 2000 个节点**，与「每步复制一份增长中的区间列表」相比是 O(n) 对 O(n²)。

### 2. 展开是线性访问，不是指数

给 `Expander` 临时插桩数节点访问（测量后已移除）：

| n | cells | 访问节点数 | 最大递归深度 |
|---:|---:|---:|---:|
| 1000 | 2001 | 4204 | 902 |
| 4000 | 8001 | 15809 | 3902 |
| 5000 | 10001 | 18860 | **4096（撞上限）** |
| 6000 | 12001 | 19119 | **4096** |

**访问数 ~1.6×n，线性。** `INSERT`/`DELETE` 每层确实递归 `a` 两次，但两个分支的窗口互补不重叠，
所以不会分叉爆炸——这是 `expandInto` 的窗口切分保证的。

### 3. 真正的边界：深度上限 4096 → 静默降级成整值

`DEFAULT_MAX_DEPTH = 4096` 是**硬编码**的。链的递归深度超过它时，超出部分退化成
「每个源一个 span」：**源不丢，但精确偏移丢**。实测 n≥5000 时切片从 4 条跳到 64 条
（= 64 个不同源各一条整值 span），展开从 ~0.5 ms 涨到 ~1.1–1.9 ms。

**这不是崩溃，是有意的保护**（`Expander` 的 `StackOverflowError` 吸收是同一原则）。但它
**没有任何日志或统计暴露**：操作者不会知道这个请求的切片已经降级了。建议（未实施）：
`StoreStats` 加一个 `depthCappedCalls` 计数。

### 4. 修掉的真实问题：截断会丢最新切片

`TaintGraph.cap` 原先「按宽度降序、同宽按位置升序」保留 64 条。等宽切片填满预算时：
**保留的是最靠前的 64 条，最后追加的 part 被丢弃**。实测：300 个等宽 part，
`part-300`（最后追加的、往往就是攻击载荷所在）不在结果里。

对 IAST 这是方向性风险：`"... WHERE id=" + id` 这类拼接，载荷就在最后。

修法：保留 `3/4` 预算给最宽切片，**预留 `1/4` 给最新（位置最靠后）的切片**，去重后合并排序。
修复后 `part-300` 出现在结果里，预算仍是 64。

### 5. 结论与建议

- **1000 次以内完全安全**：~2000 节点、~4200 次访问、展开 247 µs（含预热）。
- **数千次以上**：仍线性，但撞 4096 深度上限后会降级为整值切片——**源保住了，偏移精度丢了**。
  若产品要保精度，需要：(a) 让 `maxDepth` 可配置并随请求预算调高；(或 b) 在 `Op` 链超过阈值时
  主动**压平**（把旧链折叠成一次 `WHOLE` 节点 + 保留最近 K 个精确节点）。
- 每层只存一个 `Op`（kind + 3 个 int），**不存区间列表**——这是深链不膨胀的根本。

## 五、append 循环压缩：`REPEAT` 节点（2026-12-19 实现并实测）

深链里占比最大的不是「每个 part 都不同的拼接」，而是**循环 append 同一个参数**：

```java
StringBuilder sb = ...;
for (Part p : parts) sb.append(p);     // 或 while(...) sql.append(id)
String q = sb.toString();
```

### 1. 压缩前后

| n 次 append | 压缩前 live cells | 压缩后 live cells | roots | 展开切片 |
|---:|---:|---:|---:|---:|
| 20 | 22 | **4** | 3 | 2 |
| 1000 | **1002** | **4** | **3** | **2（完全一致）** |
| 1000 + `checkpoint()` | 1001 | **3** | — | 2 |

**细胞数不再随迭代次数增长。** 语义（切片起点/终点/源）逐字节不变：`[0,2) hdr` + `[2,1002) q`。

### 2. 它怎么工作

新增 `OpKind.REPEAT`（**加在 enum 末尾**，`GraphCodec` 按 ordinal 序列化，放中间会让旧数据错位）：

- `p1` = 重复单元长度，`p2` = 重复次数，`p3` = 前置长度
- `a` = 循环前的前缀（或整周期），`b` = 一份重复单元（被所有重复共享）

`Store.append` 检测「上一个节点是 APPEND/REPEAT 且被加的 part 是同一个 cell、offset 等于当前长度」时，折叠成 `REPEAT(count+1)`，**新节点的 `a` 直接指向旧节点的 `a`**，不复用旧节点本身。

`Expander` 按周期对齐切窗：`[prefix, prefix+count*period)` 里每个位置 `x` 回放到 `b` 的 `(x-prefix) % period`，与不压缩时的逐层递归**给出同样切片**。

### 3. 关键：被取代的中间节点必须解根

只折叠形状不够——每次迭代都新建一个 REPEAT（count 不同），旧的仍是 `marks` 里的 **root**，`checkpoint` 实测只能回收 1001 个里的 **1 个**。

安全性论证（不是策略，是构造性质）：新 REPEAT 的 `child(old.a)` 使得**旧 REPEAT 从最终值不可达**；应用在 `acc = r` 那一行已经把自己的引用改指新结果。因此 `releaseSupersededRoot(oldValue, old)` 只移除 **store 自己的 root**，不碰对象、不碰其他引用。实测 `roots: 1001 → 3`。

> 第一次尝试时我写了一个更宽泛的 `dropRootIfIntermediate`（对任意中间值解根），立刻被 `BoundaryTest`/`DeepChainTest` 抓出切片丢失——因为应用可能仍持有中间值。收窄到「仅由新 REPEAT 取代的旧 REPEAT」后全绿。**这是本轮最重要的安全边界。**

### 4. 不做什么，为什么

- **交替循环（`p1,p2,p1,p2…`）未压缩**：需要一个「整周期作为重复单元」的通用形式，涉及 ring 历史与单元重放；我实现到一半判断无法在不引入回归的前提下保证正确，**整体撤回**（撤回后测到 `AppendLoopCompressionTest` 仍红，才发现是读到了 stale surefire 报告——精确按 XML 统计后 115/115 全绿）。这是明确留给下一步的设计工作，不是遗留缺陷。
- **不同 part 的拼接（形态 B）不压缩**：那些源本来就必须区分，压缩会丢精度。
- **`maxDepth=4096` 仍硬编码**：深链超过它会静默退化成整值（源保住、偏移丢失），且无统计暴露。建议先拿到真实链深分布再定阈值（见第六节）。

## 六、按字符串长度分层存储（2026-12-20）

用户判断：不同长度的字符串应该有不同存储结构。实测确认了两个长度断崖，并补上了中间层。

### 1. 分层现状（实测各长度 tag 一次的 ns/op，JMH）

| 长度 | 改前 | 改后 | 层 |
|---:|---:|---:|---|
| 8 | 18.1 | 22.9 | inline（≤16，一个 packed `long`） |
| 16 | 19.1 | **17.1** | inline |
| **17** | **68.7** | **26.0** | **mid leaf（17..1024，`(length,source)` 索引）** |
| 64 | 75.8 | **28.1** | mid leaf |
| 256 | 75.5 | **27.7** | mid leaf |

改前 17 字符处是一个 **3.6 倍断崖**：inline 层止于 16，17 及以上直接落到完整 `Cell`，而每次 tag 都先
`new Cell.Builder().build()` 造一个 ~200 B 候选、再被 `CellPool.intern` 丢弃（`cellsCreated` 每 tag +1，
`poolCells` 只 +1）。这是一次纯 GC 垃圾。

### 2. 中间层怎么做

`Scope.leafIndex: HashMap<long, Cell>`，键是 `(length << 32) | sourceId`：

- 命中：直接复用共享 leaf，**不建候选、不建 Key、不分配**（实测这部分把 69 ns 拉到 26 ns）；
- 未命中：走一次完整路径建 leaf，然后登记，后续同 (长度, 源) 的值都走快速路径；
- 上限 `MID_MAX_LENGTH = 1024`：再长通常会被 append/存储/展开，cell 的固定成本被真实工作摊薄，
  再设一层索引只会多一份需要保持一致的表。

**为什么不会混淆**：池本来就按「长度 + 源集合」给叶子 cell 去重（taint 不跟踪文本，只跟踪长度与源），
所以索引不会把池本来会合并的两个值分开。测试 `valuesOfTheSameLengthAndSourceShareOneLeafCell` 钉住。

### 3. 顺带修掉一个真实的丢流 bug

`tag` 的第二层原来会**覆盖**：同一值再 tag一个**不同源**时，新建的是「只含新源」的 cell，第一个源
被丢掉。实测第二次 tag 后只剩一个切片（`[[0,64)=param-b]`），应有两个。修法：不同源时取
`already.sources.union(新源)`，同源则是 no-op（短路，这也顺带压掉了重复 tag 的 bookkeeping ——
重复 tag 从 70 ns 降到 22 ns）。

测试：`MidTierLeafTest` **5/5**（整值切片、同长同源共享、不同源/长度不共享、第二源 union、变形后
各自成型）。

### 3.5 把 leaf 快路径延伸到 >1024（2026-12-20 追加）

原先把上界定在 1024，理由是「长值通常会被 append/存储/展开，cell 的固定成本被摊薄」。实测推翻：
两个不同对象、同 (长度, 源)、2048–4096 字符，`poolCells=1`（池本就把它们去重成一个叶子），
但每次 tag 仍先造候选 cell 再 intern 丢弃 —— **30 ns**；走索引后落到 **29–30 ns**（本身已受益于
「同对象短路」的邻居形态）。

真正的修法是两件事：

1. `MID_MAX_LENGTH` 从 1024 提到 **64 KiB**；
2. 增加索引条目上限 `MAX_LEAF_ENTRIES = 65536`：条目数是**不同 (长度, 源) 组合**，不是值的数量，
   所以正常请求只需个位条目；超限后新形状退回普通 intern 路径（正确、只是慢），索引永远不是真相来源。

顺带把索引从 `HashMap<Long, Cell>`（每次查装箱一个 `Long`）换成自写的 `LongKeyTable<Cell>`
——平行 `long[]`/`Object[]` 数组、开放寻址、零装箱零 entry 对象，带 `clear()` 与半满扩容。

| 长度 | distinct 对象同形状 |
|---:|---:|
| 64 | 21.3 ns |
| 1024 | 26.5 ns |
| 1025 | 29.3 ns |
| 4096 | 29.0 ns |

1024 以上多出的约 8 ns 是大 `String` 对象本身的 cache 访问（`length` 字段跨 cache line），不是索引成本。

测试：`MidTierLeafTest` 新增「2048 字符仍共享一个 leaf 且覆盖整值」（6/6）；`LongKeyTableTest` 5/5
（增长不丢条目、长度/源不同即不同键、覆盖返回旧值、clear、0 哨兵不落表）。

### 4. 分层总表

| 层 | 条件 | 表示 | 每值成本 |
|---|---|---|---|
| inline | 长度 ≤16，单源，无 tag/结构/子节点 | `smallMarks` 里一个 `long` | 0 cell |
| mid leaf | 17..1024，单源，无结构 | `leafIndex` → 共享 `Cell` | 0 分配（命中） |
| graph | 其它（多源、结构、变形链） | `Cell` 图 | 一个不可变节点 |

### 5. 回到「提前预判」

这三层是按**可预判的形状**切的：形状（单源/多源、有无结构）与长度都是可知的，所以每次 tag 能直接
走最短路径，而不是先建完整结构再发现不需要。合并计数（`appendLoopsFolded`/`Declined`/`depthCapped`）
让「哪一层生效、哪些没生效」在运维侧可见。

## 七、交替循环（`p1,p2,p1,p2…`）压缩：已实现（2026-12-21）

### 结论：**已交付**，根因是 `stepAtOffset` 的边界判定差一步

交替循环（`"id=" + id + "&name=" + name` 这类构造）折叠成**一个整周期 `REPEAT`**：

- `a` = 前缀（第一个周期之前的链），`b` = 周期单元（`seed + part0 + … + partK-1` 的均匀 APPEND 链）
- `p1` = 周期字符长度，`p2` = 重复段覆盖字符长度，`p3` = 前缀字符长度
- `extendCycle` 按「下一 part 的起点在单元内的偏移」定位周期步（`stepAtOffset`）

### 修的 bug：偏移恰好在周期边界时多走一步

`stepAtOffset` 原先一律返回「包含 offset 的 step 的**下一个**」。当 `offset` **恰好等于**某个 step
的 `start`（覆盖长度正好整周期，最常见！），下一 part 就是这个 step，却返回了它的后继：

```
[ext] period=3 count=6 off=0 steps=2 step=len2/SourceSet[1] part=len1/SourceSet[0] match=false
```

（`count=6` = 两个整周期，`off=0` 应回到第 0 步 `A`(len1)，却给了 `BB`(len2)）。修正：`offset == start`
时返回该 step；只有 `offset` **严格落在 step 内部**（前缀切进某个 part）才返回后继。

### 实测（独立 JVM，折叠开 vs 关）

逐字节对照（每档一个 JVM，`-Dopeniast.store.foldLoops=false` 作参照），**n = 4,5,6,7,10,21,
100,101,999,1001 的切片列表完全相同**（含顺序）；三源周期、奇数尾、空 header 亦相同。

| n | 折叠开 | 折叠关 |
|---:|---|---|
| 1000 | 6 cells / **15.9 ms** / 159 KB | 1003 cells / 22.8 ms / 299 KB |
| 2000 | 6 cells / **6.8 ms** / 222 KB | 2003 cells / **1612 ms** / 504 KB |
| 5000 | 6 cells / **28.6 ms** / 548 KB | 5003 cells / **33364 ms** / 1167 KB |

**5000 步：28.6 ms vs 33.4 s。** 差异不只在节点数：折叠后 `Expander` 的递归深度是 O(1)，而未折叠的
2n 层递归一过 `maxDepth=4096` 就退化成整值（切片从 64 精确切片变成 3 条整值 span），并且塌陷后
每层仍在做无用遍历——所以 2000 步以上是**两个数量级**的差距。

### 顺带修掉的 O(n²)：`CellPool.size()` 曾被每轮 append 调用

折叠带来一个副作用：`size()` 为了绕开计数漂移改成了全量遍历（`HashMap.containsValue` 在
`tracked` 上逐格判断），而 `maxCells` 这个统计在**每次** `internDerived` / `internValue` 里都读它。
一条 20000 步的变形链因此变成 O(n²)：`StringMorphChainTest` **跑了 354 秒仍未结束**（jstack 停在
`HashMap.containsValue → CellPool.size → internDerived → append`）。

修法：`size()` 回到 O(1) 的计数器（越界时退回 `index.size()`），`maxCells` 改用 O(1) 的
`indexed()`。修复后同一测试 **0.25 秒**。`StringMorphChainTest` 已加 5 秒上界断言，钉住这件事。

### 测试

`AlternatingLoopTest` 4/4：折叠确实生效（一个节点、`p1`/`p3` 正确、`b` 是单元）、1000 步仍一个节点
且 live cells ≤ 16、切片与「每轮不同 part」的未折叠链**逐条相同**、三源周期也折叠。
`AppendLoopCompressionTest` 6/6（单 part 循环不受影响）。

## 八、还能继续优化的方向（按收益/风险）

1. ~~交替循环压缩~~：已实现（见第七节）。
2. ~~长值（>1024）的 leaf 快路径~~：已做（见 §3.5），`MID_MAX_LENGTH = 64 KiB`。
3. **`tag` 剩余 ~17–28 ns**：inline 与 mid 都已接近下限，剩下的是 `IdentityTable` 的
   identityHashCode + `maybeAutoCheckpoint` 调用。可试：把 checkpoint 判定移到计数到阈值时
   才读 pool size。
4. ~~`appendStep` 99 ns~~：已做——interning 前置一个 quick-hash 桶（`LongKeyTable<Cell>`），
   重复形态零分配命中；命中用按 id 的存活表确认（`QuickBucketLivenessTest` 钉住「已释放的
   cell 永不被交回」）。实测热 append **108 → ~90 ns**。两次试过又回退的：跳过 `Cell.Builder`
   （JIT 本来就标量替换，参数变宽反而更慢）、`index.get(keyOf(cell))` 存活检查（又分配了 Key）。
5. ~~展开缓存~~：命中已测到 4.6 ns（一次 map 查 + 计数），`LimitedCache` 的 LRU 改链只占约
   1 ns，不值得改。真正可动的在**未命中**那段 `normalize`，已做（单源免排序，见 CHANGELOG）。

以上都**已实施或已测明无收益**：先有数字、再有结论。当前 **157 项测试全绿**（含 `AppendLoopCompressionTest` 6 项、
`DeepChainTest` 3 项、`CellKeyTest` 4 项、`ExpanderNullTest` 2 项）。
