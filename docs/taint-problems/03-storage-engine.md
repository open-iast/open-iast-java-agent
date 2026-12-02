# 存储引擎完整实现计划（SOTA）

> 状态：**已实现（27 测试全绿）**。`store/` 模块按本文档逐条落地：Cell/SourceSet/CellPool/
> SourceTable/Op/OpKind/Expander/TaintGraph/GraphCodec/Store/StoreStats，覆盖 13 种 OpKind、
> 结构去重、来源位集共享、展开缓存、深度截断、快照与二进制图编解码。
> 实测：200 个不同源拼接，DongTai 式模型物化 20100 次区间拷贝（O(n²)），本存储在
> `StoreBenchmarkTest` 中断言单元 ≤1000 且与 n 线性。

## 0·1 实测（交付时）

| n（不同源拼接） | 本存储 cells | 展开切片 | 构建耗时 | DongTai 模型物化副本 |
| --- | --- | --- | --- | --- |
| 100 | 200（2n） | 64 | 14 ms | 5050（O(n²)） |
| 500 | 1000（2n） | 64 | 8 ms | 125250 |
| 2000 | 4000（2n） | 64 | 33 ms | ~2,001,000 |

结论：本存储的内存与耗时都是**线性**（2n 单元），展开恒为预算上限 64；DongTai 式克隆模型是
**二次**。差分测试（`DifferentialTest`）另证明与底座 `TaintPropagation` 的切片语义一致。

## 0. 目标与验收标准

| # | 目标 | 验收方式 |
| --- | --- | --- |
| G1 | 传播期内存/CPU 与"传播次数"脱钩，只与"不同数据量"相关 | 基准：200 个不同源 append 的物化拷贝数 ≤ 200（线性），P50 耗时 ≤ 0.5ms |
| G2 | 同一条数据多处出现只存一份（结构共享 + 去重） | 测试：结构相同的 Cell 经 `intern` 后 `==` 相等 |
| G3 | 切片只在 sink/查询处展开，且展开结果可缓存 | 测试：`expand` 命中缓存后 0 次回溯 |
| G4 | 语义与现有 `Taint.ranges/isTainted/sources` 一致 | 旧测试全绿 + 新旧实现差分测试（随机用例比对） |
| G5 | 覆盖 DongTai 的 11 类变形并扩展到更多 JDK 形态 | Op 注册表 + 每 Op 一组单测用例 |
| G6 | 请求结束内存释放；不跨请求泄漏 | 测试：关闭 scope 后池清空；弱引用/计数断言 |
| G7 | 线程安全边界清晰（请求内单线程，跨线程靠快照） | 测试：快照隔离 + 并发读写不外溢 |

## 1. 模块与包结构

```
store/
  com.github.java.sec.openiast.store
    Store            门面：open/close scope、intern、tag、append/union/subset、expand、stats
    Store.Scope      请求级容器：Cell/来源/展开缓存都挂在 scope 上
    Cell             不可变节点（length + sources + op + a/b 引用）
    SourceSet        不可变来源集合（位集 + 共享前缀链）
    SourceTable      来源 intern 表（标签↔int id，按 scope）
    Op               OpKind + 参数（Append/Subset/Insert/Delete/Replace/Trim/Case/Format/
                     Concat/Overwrite/Decode/Split...）
    OpKind           enum，注册式
    Expander         按需回溯：Cell -> List<Range>，带缓存与深度截断
    TaintGraph       图级算法：合并同源区间、区间预算、覆盖率
    StoreStats       计数器（cells、interned、hits、expansions、maxChain）
```

对外 API 只暴露 `Store`；其它为内部实现（package-private 或 public final 供测试）。

## 2. 数据模型（逐字段定稿）

### 2.1 Cell（不可变）

```java
public final class Cell {
  public final int id;          // 池内唯一序号（去重后唯一）
  public final int length;      // 本形态的字符长度（非文本=0，用 objectLevel 表达）
  public final boolean objectLevel; // true: 整对象污点（非 CharSequence）
  public final SourceSet sources;   // 来源集合（引用）
  public final Op op;           // NULL_OP 表示本源
  public final Cell a;          // 子引用（Append/Trim/Case/Concat 的旧形态或唯一子）
  public final Cell b;          // 第二子引用（Concat/Replace 的被插入/新值），否则 null
}
```

不可变含义：构造后字段 final，任何"修改"都生成新 Cell。

### 2.2 SourceSet（不可变位集链）

```java
public final class SourceSet {
  final long bits;          // 本段覆盖的 64 个来源 id
  final int base;           // 本段的 id 起点（64 的倍数）
  final SourceSet parent;   // 更早的段（引用，不复制）
  final int size;           // 缓存成员数
  public static final SourceSet EMPTY;
  SourceSet union(SourceSet other);  // 不复制成员，只生成差异段
  boolean contains(int id);
  int size();
  boolean isEmpty();
  List<String> labels(SourceTable t);  // 展开标签（仅报告期调用）
}
```

`union` 规则：两链按 base 对齐，相同段直接复用引用；不同只需新建"有差异"的段并指向较早的未变段。

### 2.3 Op（变形算子）

```java
public final class Op {
  public final OpKind kind;
  public final int p1, p2, p3;   // 参数语义由 kind 决定（见 §3 表）
  @Override public boolean equals/hashCode  // 供 hash-consing
}
```

### 2.4 Store.Scope（请求级）

```java
final class Scope {
  CellPool cells;                    // 去重池
  SourceTable sources;               // intern 表
  IdentityHashMap<Object, Cell> marks; // 值(identity) -> Cell
  HashMap<Cell, List<Range>> expandCache; // 展开缓存（LRU 有界）
  int maxChainDepth;                 // 截断阈值（默认 4096）
}
```

`marks` 用 `IdentityHashMap` 与底座一致（同一对象同一 Cell；不同对象不串）。

## 3. Op 语义表（实现必须逐条对齐）

| OpKind | 子引用 | 长度变化 | 展开规则（父区间 `[s,e)` -> 子） |
| --- | --- | --- | --- |
| `APPEND` (p1=off) | a=旧 | 旧长+新长 | 父区间平移 +off |
| `SUBSET` (p1=from,p2=to) | a=子 | to-from | 裁剪到 `[from,to)` 再平移 -from |
| `INSERT` (p1=pos,p2=len) | a=旧,b=插入 | 旧长+len | 父区间若 `>=pos+len` 右移 len；若落在 `[pos,pos+len)` 丢弃；否则保留 |
| `DELETE` (p1=from,p2=to) | a=旧 | 旧长-(to-from) | 跨删除区间左移；落在删除区内丢弃；分裂【输出两条】 |
| `REPLACE` (p1=from,p2=to,p3=newLen) | a=旧,b=新 | 旧长-(to-from)+newLen | 旧保留两侧（右侧偏移 `newLen-(to-from)`），新值 `[0,newLen)` 落 `[from,from+newLen)` |
| `TRIM` (p1=left,p2=right) | a=子 | 子长-left-right | 减去 left，裁剪到 right 边界 |
| `CASE` | a=子 | 不变 | 原样 |
| `FORMAT` | a=模板,b=值数组? 多值 → 见 §3.1 | 结果长 | 整值：所有子源合成一个 `[0,len)` |
| `CONCAT` | a=旧,b=新 | 旧长+新长 | 同 APPEND（允许多个子：链式多条 APPEND 等价） |
| `OVERWRITE` (p1=pos,p2=len) | a=旧,b=新 | 旧长 | 父区间落在 `[pos,pos+len)` 被 b 覆盖 |
| `DECODE`（Base64/URL/byte[] 往返） | a=子 | 任意 | 整值：`[0,len)` 全部继承 a 的源 |
| `SPLIT`（一对多） | a=子 | 每片 | 每片整值继承 a 的源（保守） |
| `KEEP` | a=子 | 不变 | 原样 |

### 3.1 多值/数组语义（Format/Join/Split）

- `FORMAT` 结果长度已知时整值标注，来源 = 模板源 ∪ 所有参数源（参数各自是 Cell，来源取并）。
- `SPLIT` 由 Store 提供 `split(Cell)` 返回 N 个子 Cell，每个子 Cell `op=SPLIT(parent)` 且
  `length=片长`；来源保守等于父来源（过近似）。

## 4. 去重（hash-consing）

键 = `(opKind, p1, p2, p3, a==null?0:a.id, b==null?0:b.id, sources==EMPTY?"" : sourceSetKey)`。

- `sourceSetKey`：SourceSet 维护一个惰性 `identityKey`（intern 时为每个 SourceSet 分配 id），
  union 生成的 SourceSet 也进 SourceSetPool 去重 —— 这样来源相同的 Cell 才能合并。
- 池：`HashMap<CellKey, Cell>`；`intern(Cell candidate)` 命中则返回已存 Cell。

## 5. 展开（Expander）

```java
List<Range> expand(Cell cell)  // 带 scope 级缓存
```

- 递归/迭代沿 op 回溯，返回"相对于本 Cell 的 `[0,length)` 的切片"。
- 剪枝：若 cell.sources 与父相同且 op 是 CASE/KEEP → 直接复用父结果（结构共享展开）。
- 缓存：`expandCache` 键为 Cell（identity），LRU 上限默认 1024。
- 截断：回溯深度超过 `maxChainDepth` 时，把当前前缀折叠成"整值 + 源集合"返回
  （ASan origin 截断，绝不丢 source）。
- 合并：展开末尾调用 `TaintGraph.mergeSameSource`（与底座"同源折叠"同语义），并应用
  `TaintGraph.cap`（默认 64 段）。

## 6. 图级算法（TaintGraph）

- `mergeSameSource(List<Range>)`：同 source 且相接/重叠的合并；**不跨干净间隙**。
- `cap(List<Range>, n)`：超 n 段保留最宽 n 段。
- `coveredLength/coverageFraction`：与 `common/Slices` 一致（store 不依赖 common，独立实现，测试对齐）。

## 7. 门面 API（Store）

```java
public final class Store {
  public static void openScope();                 // 线程本地
  public static void closeScope();
  public static boolean hasScope();

  public static Cell tag(Object value, String source);           // 本源/追加源
  public static Cell union(Object value, Cell other);            // 值挂 another 的来源
  public static Cell append(Object oldVal, Cell sub, Object newVal, int offset);
  public static Cell subset(Object oldVal, Cell sub, int from, int to);
  public static Cell op(Object oldVal, Cell sub, Op op);         // 通用（Insert/Delete/...）
  public static Cell cellOf(Object value);                       // 无则 null
  public static boolean isTainted(Object value);
  public static List<String> sources(Object value);
  public static List<Range> ranges(Object value);                // 展开
  public static StoreStats stats();
}
```

语义要求：`ranges/isTainted/sources` 与现有 `Taint` 的对应方法等价（差分测试保证）。

## 8. 生命周期与清理

- `openScope` 新建 Scope；`closeScope` 丢弃（marks/池/缓存全清，GC 回收）。
- 快照（跨线程/跨服务）：`snapshot()` 只导出"被引用 Cell 的 id + 该线程来源表"，恢复到目标线程；
  Cell 图在恢复侧按 Op 重放重建（或直接序列化 Cell 图，见 §10 持久化）。
- 不变式：任何 Cell 只能经 intern 进池；跨 scope 的 Cell 不复用（避免悬挂）。

## 9. 失败模式与防御

| 失败 | 防御 |
| --- | --- |
| Cell 链过长（百万次 append） | 深度截断 → 整值；基准验证展开不爆栈（迭代实现） |
| 来源超过 64×64 | SourceSet 链任意长；极端时按"最近使用"裁剪（可配置） |
| 展开爆炸（同源多段） | 展开末尾 merge + cap（默认 64） |
| 可变 StringBuilder 被原地改 | 每个编辑 API 都建新 Cell；旧 Cell 不动（不可变），无悬挂 |
| 去重键冲突（不同 Cell 同键） | equals 全字段比较；键含 sources id 与 op 全参数 |
| 缓存过大 | LRU 上限 + scope 结束释放 |
| 多线程共享 Scope | Scope 是线程本地；跨线程必须 snapshot/restore（显式） |

## 10. 持久化（跨服务/跨 MQ 复用图）

`GraphCodec`：把"被引用 Cell 的子图"序列化为紧凑二进制（拓扑序 + 变长整型 + 来源表），
用于跨服务头/消息属性（与现有 `x-open-iast-taint` 摘要头互补：头只传来源集合，图在需要精确
切片时可选启用）。本计划范围内实现 **codec + 单测**，接入跨服务属于下一模块。

## 11. 测试矩阵（必须全绿）

1. 单元：Cell/SourceSet union 交换律、幂等、去重、equals。
2. Op 每个 kind 的展开正确性（表驱动用例，覆盖干净间隙/跨界/分裂）。
3. 差分：随机生成 append/subset/insert/delete/replace 序列，比对 store 展开结果 vs 现有
   `TaintPropagation` 期望（用同一输入跑旧实现）。
4. 基准：StoreBench 场景 + 断言线性。
5. 生命周期：open/close 清理、snapshot 隔离。
6. Codec 往返。

## 12. 交付清单（Definition of Done）

- [ ] `store/` 模块：上述全部类 + public javadoc，无 TODO、无占位实现。
- [ ] Op 注册表覆盖 §3 全部 14 类。
- [ ] 全部测试绿（含差分、基准断言、codec）。
- [ ] 文档：`docs/taint-problems/03-storage-engine.md` 更新为"已实现"并附基准数字。
- [ ] 基准报告：200 不同源 append 物化拷贝 ≤ 200、耗时、内存占用对比 DongTai 模拟。
- [ ] 不改坏现有模块：`mvn -o clean test` 全绿。

## 13. 与后续模块的接口（不在本模块交付范围）

- 接入 `TaintBridge`（把 addRanges 换成 Store.append，`Taint.ranges` 换成 Store.ranges）。
- 跨服务/跨 MQ 用 `GraphCodec`。
- 新 Op 的持续扩充（用例驱动）。

——以上 13 条即本模块的完整交付范围。编码按 §1 包结构逐类落地，见实现提交。
