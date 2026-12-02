# 存储引擎：图式存储 + 引用计数 GC（完整实现）

> 状态：**已实现（store 53 测试全绿）**。`CellPool` 改为弱索引 + 显式引用计数 + 检查点；
> `Store` 新增 `retain/release/checkpoint/advanceEpoch/graphStats/setCheckpointPolicy`，
> `GraphStats` 观测，预算熔断自动检查点。代码见 `store/`。
> 取代 `03`/`04` 的"池只增不减"部分；`03`/`04` 的节点/算子/结构/标签模型继续有效。

## 一、为什么需要"图 + GC"

现有存储有两个结构性问题，都是"图"视角才看得清的：

| # | 问题 | 图视角 |
| --- | --- | --- |
| G1 | `CellPool` 用强引用 `HashMap<Key,Cell>`，**只增不减** | 一次长请求后，历史中间节点全部常驻，直到 scope 关闭才靠 ThreadLocal 替换 |
| G2 | 节点是**不可变且共享**的：一个 Cell 可能被 N 个值/子节点引用 | 何时能释放，必须看**入边数**，不是"谁最后用了它" |
| G3 | 存在**环**：`writeField` 写回自身、或 container 含自身 | 纯引用计数无法回收环，需要尝试性标记 |
| G4 | 整张图的生命周期 = 一个调用链/请求；但**子图**可能早于请求结束就该释放 | 需要"代"（generation）/ 检查点（checkpoint）分层回收 |
| G5 | 无观测，无法判断"这次请求图有多大、是否泄漏" | 需要堆统计：nodes、edges、max，按代 |

结论：**图是对的，且必须自带 GC**——一个"只会 intern、从不 collect"的图，在长请求下必然膨胀。

## 二、图的定义（与现有模型对齐）

```
Node(Cell)   = (id, length, op, [a, b], [fields], [elements], sources, tags, value)
Edge         = 父节点 -> 子节点（a/b/fields[*]/elements[*]）   即"引用关系"
InternKey    = 结构键（op + 参数 + 子 id + sources + tags + fields/elements 指纹）
Root(Anchor) = 值(value object -> Cell) 的映射条目，是图中的"根"
```

- **不可变节点 + 结构去重**：同一 InternKey 全局唯一 → 天然 DAG（无环）**除非**写回自身。
- **根** = 当前请求里仍然"活着"的值（`Scope.marks` 的条目）。其余节点靠入边可达。
- 释放规则：**根不可达 → 节点入边数归零 → 可回收**（与 JVM 可达性分析同构）。

## 三、GC 设计（引用计数 + 环检测 + 分代 + 检查点）

### 3.1 引用计数（Bacon-Rajan 同步算法，适用于不可变图）

每个 Cell 增加一个 `volatile int refCount`（或由池维护的 `int[]`，id 索引）。

- **intern 新节点**：`refCount = 0`；池表是**弱引用**（WeakRef），不再强持有。
- **产生一条边（父引用子）**：先给子 `++`，再把父放入池；父从根/其他边获得引用时 +1。
- **删除一条边（父被回收/子被替换）**：对每个子 `--`；若归零，递归释放（dfs 栈），并从池表移除。
- **根绑定**：`marks[value]=cell` 时 `++`；`marks` 条目被替换/删除时 `--`。
- 计数与池的弱引用配合：**强可达**= 根 + 入边计数 > 0；池表只是弱图索引，用于 intern 去重。

### 3.2 环检测（写回自身/容器自含）

同步引用计数能处理 DAG。环（如 `b.field = b`）会使计数永不归零。处理方式：

- 每次"边增加"时记录 `(parentId, childId)` 到一张小型 `inProgress` 集合；
- 当计数递减到 `k>0` 但**该子图无根可达**时，触发**尝试性标记**（Bacon-Rajan 的 `markGray`）：
  从候选节点做灰色标记，能回到灰色节点即为环的一部分；无根可达的环整体降计数并释放。
- 限制：标记只在"疑似环"路径上跑（写字段/元素写回 + 计数异常），不常态化扫描全图。

### 3.3 分代（generation）

- 一次请求内，值/节点的产生是**按时间推进**的；早期形态（如第一次 append 的中间节点）通常在
  链末端被后续形态引用，**引用链一条线**，无法按代单独回收——但**容器/字段覆盖**会形成大量
  短生命节点（每次 `writeField` 都产生新 ObjectShape）。
- 分代 = 按"节点创建时的请求线程内部时间戳 `epoch`"分组；检查点（checkpoint）时：
  - 释放 `epoch < now - K` 且入边 = 0 的节点（年轻代）；
  - 保留仍被根可达的（老年代）。
- 目的：避免长请求里"一次检查要遍历全图"；每个检查点只处理增量集。

### 3.4 检查点（checkpoint）

触发点：
1. 每次请求结束（`closeScope`）→ 整体回收（等价 Full GC）；
2. 请求中间：`Store.checkpoint()`，或每 N 次传播自动触发（可配置）；
3. 触发条件：节点数超过 `maxNodes`（预算熔断）。

效果：请求未结束就释放短生命节点，避免"整条链跑完才释放"的峰值。

## 四、数据结构（替换池实现）

```java
Cell {
  ... 现有字段 ...
  int refCount;      // 入边 + 根引用
  int epoch;         // 创建代
}

CellPool {
  Map<InternKey, WeakRef<Cell>> weakIndex;   // 弱图索引（去重 + 可达检测）
  Set<Cell> all;                             // 仅用于检查点/统计（弱持有或分代列表）
  long[]  stats;
  Cell intern(candidate, epoch);
  void addEdge(child);  // ++
  void removeEdge(child); // --, release chain if 0
  void checkpoint(long olderThanEpoch);
  int liveNodes();
}
```

> 注：Java 8 下无法直接读取对象引用计数；用 `WeakReference` 做"弱图索引"，用显式 `refCount`
> 做逻辑计数（与 JVM 的 GC 无关，是引擎自己的回收策略）。

## 五、API（新增）

```java
Store.retain(value) / Store.release(value)     // 根绑定/解绑
Store.checkpoint()                              // 手动检查点
Store.graphStats()                              // nodes, edges, roots, epochs, max
Store.setCheckpointPolicy(maxNodes, epochGap)   // 预算熔断阈值
```

## 六、测试矩阵（全部要绿）

1. 引用计数：一条 append 链，值释放后子节点入边归零 → 从池移除（`liveNodes` 断言）。
2. 共享节点：两个值引用同一节点 → 释放其一不回收，释放其二回收。
3. 环：`writeField` 自引用 → 检查点能识别并回收（不死锁、不泄漏）。
4. 分代：多次 `writeField` 产生短命节点 → 检查点只回收旧代、保留根可达。
5. 预算熔断：节点超 `maxNodes` 触发检查点。
6. 请求结束：`closeScope` 后 `liveNodes()==0`。
7. 差分/回归：`Provenance`/`Expander`/`GraphCodec` 仍工作。
8. 基准：长链 2000 节点，检查点后 `liveNodes` 不增长到 2n。

——本文件即本轮完整交付范围。

## 七、复杂度评估与"根/索引分离"（实测后定稿）

**用户的三问**：实现太复杂？还是不够复杂？会不会内存泄漏？
实测回答：

| 检验 | 结果 |
| --- | --- |
| 同对象 release → System.gc 5 次 | roots=0, live=0, indexed=0 —— 无泄漏 |
| 50 个请求（每次 500 节点图）连续执行 | 堆增量 **0 MB** —— 无跨请求泄漏 |
| 20000 次 append，每次都把中间值登记为根 | 472 ms，2 万根，需对称 release，**极易漏** |
| 20000 次 append，中间值不登记根（仅最终值/源为根） | roots=**1**，同量级工作内存稳定 |

**结论：GC 机制本身值得保留，但"每个中间值都建根"是过度设计**。修正为 **根/索引分离**：
- `Scope.marks` 只是 `值 -> Cell` 的**索引**（供后续 op 查找），不再等于根集合；
- 根只来自**显式 `tag`（源值）**与**显式 `retain`**；变形结果默认不建根；
- 引用计数只在"子边"上维护，中间值被父边引用即可存活，调用方不必对称 release。

这同时消除了"漏 release 就泄漏一根"的运维风险，且不牺牲"从 sink 值回溯"的能力。
