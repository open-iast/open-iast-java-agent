# 存储引擎设计：引用图（Store）

> 这是整个引擎最核心、最高频的部件。目标：**观测污点传播时，JVM 的内存与 CPU 不随传播
> 次数膨胀**。原则：像 JVM 的堆一样——同样的数据只有一份，大家拿指针指向它。

## 一、先量化问题：DongTai 的实现成本（实测）

DongTai 的 `TaintRanges` 是 `ArrayList<TaintRange>`，每次传播 `clone()` 整份列表，再
`merge()` 两两 O(m²)。用一段等价模拟测（`docs/taint-problems/snippets/StoreBench.java`）：

| 场景 | 区间数 | 物化拷贝总数 | 耗时 |
| --- | --- | --- | --- |
| 100 个**不同源**拼接 | 100 | 5050 | 7.5 ms |
| 200 个不同源拼接 | 200 | 20100 | 15.1 ms |
| 200 个同源相接拼接（DongTai 也会合并） | 1 | — | ~0.2 ms |
| **节点链**（每次 append 只挂父指针）200 次 | — | **200** | **0.06 ms** |

关键：同源相接时 DongTai 能合并（所以它"看起来不慢"），但**不同源拼接时列表线性增长，每次
传播都整份复制 → O(n²) 次对象分配**，且每个后续目标各持一份，结构不共享。这正是"JVM 膨胀"。

## 二、核心思想：把"值→可变切片列表"换成"值→不可变节点图"

一句话：**传播 = 往图里加一个节点；读取 = 从节点回溯出切片。加节点 O(1)，切片只在需要时算。**

### 2.1 节点（不可变，只存引用，不存字符串/切片）

```java
final class Cell {                // 不可变，可全局共享
  final long   id;                // 结构去重用
  final int    length;            // 这个形态的长度
  final Source sources;           // 来源集合 = 链式不可变位集（见 2.4），存引用
  final Op     op;                // ∅(本源) | APPEND(sub,off) | SUBSET(sub,from,to) | ...
  final Cell   a, b;              // 子单元格引用（APPEND 是 (旧,新)；SUB 是 (子，∅)）
}
```

- 一个 Cell **只有 4 个字段 + 2 个引用**，不含任何 ArrayList/String。
- `Source.sources` 用**位集 + 链式继承**：`union(a,b)` 只生成一个新的小位集节点，不复制成员列表。
- `length` 让大多数长度相关的运算不用回溯源字符。

### 2.2 变形 = Op 算子（继承 DongTai 的 command 思路，但可穷举扩展）

DongTai 的 11 个 `TaintCommand` 直接映射成 Op 类型；你说得对，vibe coding 时代可以穷举几十到上千
种，所以 Op 设计为**独立模块 + 注册表**，case by case 加：

```
Op 族                              对应 JDK 方法
Append(off)                        StringBuilder.append / String.concat
Subset(from,to)                    substring / subSequence
Insert(pos,len)                    insert
Delete(from,to)                    delete / replaceAll
Replace(from,to,len)               replace
Trim(left,right)                   trim/strip*
Case()                             toUpperCase/toLowerCase  (长度不变)
Format(template)                   String.format / MessageFormat
Split?                             split 需要一对多 → 父 Cell 派生多个子 Cell
Base64Decode()                     decode 后长度变了，整值重标
...（注册表：OpKind + 参数）
```

**关键取舍**：Op 只描述"怎么从父节点得到我的长度/结构"，**不存结果**。展开时沿链重放 Op，
拿到每个字符来自哪个父区间。多数传播（append/concat/subset）重放是 O(链长)。

### 2.3 结构共享与去重（hash-consing）

- 每次 append 都生成新 Cell，但 `APPEND(parent=P, off=11)` 这种**结构相同**的节点可以全局唯一：
  用 `(opKind, a.id, b.id, 参数)` 做键，命中就复用已有 Cell。
- 于是同一条数据在 10 个地方出现，**只有一份节点**，10 个值各自持一个指针。
- 节点池按**请求 scope**（与 `TaintBridge` 的 per-thread scope 对齐）分配与回收，避免跨请求泄漏。

### 2.4 来源集合：位集 + 链式继承（这是"存引用不存值"的核心）

来源（`http.parameter:q`、`http.cookie:uid`…）在请求内**intern 成整数 id**（一个表，请求级）。
来源集合用两段式：

```java
final class Source {          // 不可变链表，共享前缀
  final long bits;            // 本节点携带的 64 个来源位
  final Source parent;        // 更早的来源集合（引用，不复制）
}
```

`union(A, B)` = 把 B 的链逐段 `|` 到 A（相同前缀直接复用），**生成 ≤ 链长个新节点**，不复制
任何成员。`contains(id)`、`size()`、`isEmpty()` 都是 O(链长)。一个请求内来源数通常 < 64，多数
情况 bits 一层就够，union 几乎零成本。

**为什么不用 `Set<String>`**：Set 每次 union 都要复制一份成员表，正是我们要避免的"存值"。

## 三、读取：只在 sink/查询处展开（按需切片）

```java
List<Range> ranges = Store.expand(cell, /*maxDepth=链长*/ 1024);
```

- `expand` 沿 `op` 链回溯：`APPEND(p, off)` → 父的切片全部平移 `off`；`SUBSET(from,to)` → 裁剪
  再平移；遇到不确定的 Op（Format/Decode）→ 整值一个 Range（过近似，但不断链）。
- **结果缓存**：对 int 型 sink 判定的高频值缓存展开结果（`WeakHashMap<Cell, List<Range>>` 或
  per-scope），下次直接命中。
- **深度上限**：链太长（如 10 万次 append）时，ASan 式截断：超过阈值就把前缀折叠成"整值源
  集合"，与问题一里的"有界影子"同构。

## 四、与架构的关系

```
底座 TaintBridge（现有，per-thread scope）
   ▲ 存储换实现：值仍用 identityMap 关联，但关联的是 Cell 引用，不是 ArrayList<Range>
   │
   └─ Store（新模块，包里 = 引擎的"堆"）
        ├─ CellPool     请求级节点池 + hash-consing 去重
        ├─ SourceTable  来源 intern 表（id ↔ 标签）
        ├─ OpRegistry   变形算子注册表（可穷举扩展，独立模块）
        └─ Expander     按需回溯 + 缓存 + 截断
```

- **传播层**只调 `Store.append(...)` / `Store.union(...)`，不碰切片列表；
- **兴趣层**（现有 `SinkChecker`、`FindingReporter`）调 `Store.expand(cell)` 拿到切片；
- 现有"同源折叠"逻辑退化成 expand 的一步合并（或保留在 expand 阶段做，只在读取时付一次代价）。

## 五、风险与对策（必须正视）

| 风险 | 对策 |
| --- | --- |
| `StringBuilder` 原地改（delete/insert/replace）破坏不可变链 | 每次 tx 生成新 Cell（内容重构），编辑操作 = 新 Op + 新 Cell；不拷父列表 |
| 展开 O(链长)，长链慢 | 结果缓存 + 深度上限截断（ASan 式） |
| hash-consing 全局表锁竞争 | 请求级（per-thread scope）池，无跨线程共享，天然免锁 |
| 来源位集超过 64 个 | 链式多段；仍超过极多时按"热源"裁剪（保留最近/最相关） |
| 与现有 `TaintBridge` API 兼容 | 先做内部实现层，外部 `Taint.ranges()` 语义不变（返回展开结果） |
| 新模块工程量 | 独立模块 `store/`，MVP 先做 Append/Subset/Concat/Keep 四种 Op + 位集来源 |

## 六、MVP 路线（一次只解决一个问题）

1. **设计定稿**（本文档）——现已给出节点模型、Op 族、位集来源、展开与截断、验证指标。
2. **MVP 实现**：`store/` 模块，`Cell/CellPool/SourceTable/OpRegistry/Expander`，覆盖
   Append/Subset/Concat/Keep。
3. **接入点**：`TaintBridge.addRanges` 改为"建 Cell"，`Taint.ranges` 改为"expand"，旧语义不变。
4. **基准验证**：用 StoreBench 的用例，断言 200 不同源拼接时物化拷贝 ≈ 200（与 n 线性），耗时
   ≤ 0.1 ms；保持 demo 全部 finding 不变。
5. **Op 扩展**：按实际 JDK 方法一批批加（format/split/decode/collection…），可用用例驱动。

## 七、给评审的一句话

> 不存"值的切片列表"，存"切片怎么被造出来的引用图"；每次传播加一个 O(1) 节点，只在 sink
> 处按需回溯，同结构全局去重、来源位集共享前缀——这样引擎的内存与 CPU 跟"传播次数"脱钩，
> 只跟"不同数据"有关，这正是 JVM 堆的复用哲学。
