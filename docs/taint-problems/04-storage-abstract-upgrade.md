# 存储引擎抽象升级：从"单一字符串 Cell"到"类型化污点命令"

> 状态：**已实现（store 40 测试全绿）**。四层抽象全部落地：`TaintValue` 逻辑值层、`ObjectShape`
>（Cell 上的 fields/elements 结构污点）、`TagSet` 标签位集（随传播、随 scope 清理）、`Encode/
> Validate` 语义算子、`GraphCodec` 对标签/字段/元素往返、`StoreStats` 规模观测。
> 第二轮补充：`Provenance`（从 sink 值回看变形路径与每步来源）、`SourceRef` 来源派生链
>（"来自 q 经 decode 后的形态"）、`closeScope` 主动释放全部结构 + `LeakProbe`(aliveCells)
> 泄漏探针。store 46 测试全绿。

## 一、现有抽象（`03` 交付版）的真实缺口

| # | 缺口 | 后果 |
| --- | --- | --- |
| A1 | `Cell` 只表达"一个字符串的字符区间" | bean/Map/List/数组/字段(`F:name`) 无法表达；对象级污点被压成 `length=0` |
| A2 | 来源只记"哪个 label"，不记"来源之间的派生关系" | 无法回答"这段来自 q 的哪个变形"、无法按来源/标签做细粒度判定 |
| A3 | `TaintTag`（编码/已校验）另存在 `TaintTagStore`，是第二套表 | 标签不随传播、不支持"部分编码"、作用域清理要与两套存储分别做 |
| A4 | 不可变 Cell 与可变 `StringBuilder` 混用，靠调用方再建 | 原地编辑（delete/insert/replace）无法表达"同一对象的新旧版本" |
| A5 | 图之间强引用，scope 关闭只是丢 map | 外部若持有 Cell，图泄漏；无引用计数/弱可达 |
| A6 | 无深度/规模观测 | 无法熔断超深链、超大图 |
| A7 | 无"同一逻辑值的多形态" | 一个对象在 3 个地方是同一个逻辑值，现在存 3 份 Cell 链（没有逻辑值层） |

## 二、升级后的模型（四层抽象）

```
┌───────────────────────────────────────────────────────────────┐
│ L4  逻辑值 TaintValue  （同一逻辑数据在 N 个 JVM 对象上的共享身份）   │
│     id + name + 来源 + 标签 + 当前形态 Cell                        │
├───────────────────────────────────────────────────────────────┤
│ L3  形态 Shape          （一个 JVM 值"怎么被造出来"的不可变节点）      │
│     Cell（字符串窗口上的字符区间）                                 │
│     + ObjectShape / FieldShape / ElementShape（结构污点）             │
├───────────────────────────────────────────────────────────────┤
│ L2  算子 TaintOp        （变形 + 来源/标签语义，可穷举）              │
│     Append/Subset/Insert/Delete/Replace/Trim/Case/Format/            │
│     Concat/Overwrite/Decode/Split/Keep                               │
│     + Encode(decode→tag)/Validate(tag)/FieldRead/FieldWrite/         │
│       ElementRead/ElementWrite/Union/Intersect                       │
├───────────────────────────────────────────────────────────────┤
│ L1  原语 SourceRef / TagSet（位集+共享前缀，可组合）                  │
│     来源：id + 父来源引用（派生链）                                   │
│     标签：位集链（禁止/必需语义）                                     │
└───────────────────────────────────────────────────────────────┘
```

### 2.1 L4 `TaintValue`：逻辑值层（补 A7）

一个逻辑数据（比如请求参数 q 的值）在 JVM 里可能对应多个 String 对象（String.valueOf 复制、
`new String(chars)`、跨方法重造）。它们共享同一个逻辑身份：

```java
TaintValue { long id; String name; SourceSet sources; TagSet tags; }
```

Cell 上增加 `TaintValue value` 字段：不同对象指向同一个 TaintValue → 逻辑层只存 1 条来源/标签。
**这正是"避免同一条数据重复存放"在更高一层的实现**：存储的粒度从"JVM 对象"降到"逻辑数据"。

### 2.2 L3 结构形态（补 A1）

`Cell` 拆为两种子类型（同一 `Shape` 接口）：

```java
Shape
 ├── StringShape  (原 Cell：length + 字符区间 + 子 Shape)
 └── ObjectShape  (对象级：字段表、元素表、整体污点)
      fields: Map<String, Shape>       // F:name -> 字段值
      elements: List<Shape> / Set      // 容器元素
      whole: Shape                     // 对象本身（可能为 tainted/clean）
```

`ObjectShape` 也是不可变：写字段 = 新建 ObjectShape + 覆盖该字段的引用。
这样：
- `F:name` 字段污点：`ObjectShape.fields["name"]` 指向该值的 Shape；
- `map.put(k,v)` 容器元素：`ObjectShape.elements[i]`；
- bean 整体污点：`ObjectShape.whole` + sources。

### 2.3 L2 算子扩展（补 A4、A2）

在 13 个基础 `Op` 之上加**语义算子**：

| 算子 | 语义 |
| --- | --- |
| `Encode(encoding)` | 结果 = 子 shape + 新增标签（HTML/URL/Base64…），`taint-ness` 保留，`decode` 反向可恢复来源 |
| `Validate(tag)` | 结果 = 子 shape + VALIDATED 标签（sink 的"禁止标签"能因此放行） |
| `UnionSources(other)` | 结果 = 两者来源并集，支持"合并但保留精确区间" |
| `IntersectSources(other)` | 只有同时来自两处的部分保留（如 `String.equals` 判定）|
| `FieldRead(name)` | 从 ObjectShape 的字段读出一个 Shape |
| `FieldWrite(name)` | 把子树写进 ObjectShape 的该字段（新对象）|
| `ElementRead(index)` / `ElementWrite(index)` | 容器元素读写 |
| `Reassign(version)` | 可变对象原地改：新版本链（补 A4）|

**来源派生**（补 A2）：`SourceRef` 增加 `SourceRef parent`，`encode`/`decode` 生成派生来源，
`sources` 可回溯到源头。这样报告能说"这段来自 q 经 html 编码后的值"。

### 2.4 L1 原语（补 A3）

- `TagSet`：和 `SourceSet` 同构的位集链；标签也 intern。
- `TaintTagStore` 不再独立存在：标签写进 Cell 的 TagSet，随传播、随 scope 清理。

### 2.5 生命周期（补 A5、A6）

- `ShapePool` 用弱引用 + 请求级作用域：scope 关闭时弱可达图整体被 GC 回收。
- `StoreStats` 增加 `maxChainDepth`、`maxGraphSize`、`evictions`；超过阈值时 `Expander` 截断已经
  实现，这里补"超预算时整值折叠"的熔断开关。

## 三、API 变化（保持向后兼容）

- 原 `Store.tag/append/subset/...` 保持语义，返回 `Cell`（现 `StringShape` 兼容）。
- 新增 `Store.value(name)`、`Store.field(obj, name)`、`Store.element(container, i)`、
  `Store.encode(shape, Encoding)`、`Store.validate(shape, Tag)`。
- `Store.tags(value)` 从 Cell 读标签（取代 `TaintTagStore`）。
- `Expander` 对 ObjectShape 展开为"字段/元素切片"，供 sink 判定（如 SSRF 看 URL 字段）。

## 四、测试矩阵（全部要绿）

1. 逻辑值：同内容多对象 → 共享 1 个 TaintValue，来源计数 1，内存不随对象数增长。
2. 结构：bean 字段写/读、Map/List 元素写/读、整体污点、F:name。
3. 标签：`encode` 后带 HTML_ENCODED，`decode` 后恢复来源；`validate` 后可放行。
4. 来源派生：encode 后的来源能回溯到原始 label。
5. 可变对象：StringBuilder 原地 edit 生成版本链，旧版本不受影响。
6. 生命周期：scope 关闭后图可回收（弱引用断言）；熔断阈值触发折叠。
7. 差分：结构与现有 `PropagatorInterceptor` 的 bean/容器行为一致。
8. 基准：逻辑值去重后，N 个对象同一逻辑值时 cells 不随 N 增长。

——本文件即升级的完整交付范围；编码按 §2 各层逐类落地。
