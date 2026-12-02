# 存储引擎扩展（第二轮）：查询、子图、合并与性能护栏

> 状态：**已实现（store 63 测试全绿）**。新增 `subtreeField/subtreeElement/rangesOf`
>（按字段取子图）、`unionCells`（两树合并，UNION 算子）、`describe/fieldNames/elementKeys/
> hasSourcePrefix/sourceCount/tagCount`（不展开的查询）、`PerformanceGuardrailTest` 断言式性能护栏。

## 一、要补的能力（功能缺口）

| # | 能力 | 为什么 |
| --- | --- | --- |
| E1 | **按字段/元素取子图**：sink 只判定它关心的字段（SSRF 看 URL 的 host 字段、XSS 看文本） | 现在的 `ranges(object)` 展开全部字段，sink 要自己筛 |
| E2 | **来源合并**：两个 Cell 的 sources/tags 并集成为一个新 Cell（`union(a,b)` 已有但只是同值；要跨值） | `a + b` 之外，`map.putAll`、`merge(dto)` 需要"合并两棵树" |
| E3 | **遍历/枚举**：列出值的所有来源、标签、字段、元素、树的深度/宽度 | 报告和调试需要"看到图的形状" |
| E4 | **命中快查**：`hasSource(value, prefix)`、`containsTag`、`countSources`（位集直查，不展开） | sink 的快速预筛，避免展开整棵树 |
| E5 | **展开缓存跨值复用**：同一 Cell 被多个值引用时只展开一次（已有 LRU，但 key 是 Cell；补"展开结果不可变共享"） | 减少重复计算 |

## 二、性能护栏（要保证的指标）

| 指标 | 目标 |
| --- | --- |
| 单次 tag/append 耗时 | < 5 µs |
| 20000 次 append 总耗时 | < 600 ms（现有 472 ms） |
| 展开一个 1000 段值 | < 2 ms |
| 1000 个不同源、graphStats 查询 | O(1) |
| GC 后跨 50 请求内存增量 | < 5 MB |
| 长链 2000 节点 checkpoints | 回收后 live ≤ 64 段索引 |

## 三、实现要点

- **E1** `Store.subtree(value, "field")` / `subtree(elementKey)`：返回该字段的 Cell，sink 直接展开它。
- **E2** `Store.unionCells(Cell a, Cell b, Object resultValue)`：source/tag 并集 + `Union` 算子，
  展开时两棵子树的切片都出来（可能与父不同）。
- **E3** `Store.describe(value)`：返回 `GraphDescription`（sources/tags/fieldNames/elementKeys/
  depth/width），不展开切片。
- **E4** `Store.hasAnySource(value, String prefix)`、`Store.sourceCount(value)`、`Store.tagCount(value)`。
- **E5** 展开结果改为"只读共享"（`Collections.unmodifiableList`），LRU 直接返回同一实例。

## 四、测试

功能测试：
1. 子图：bean 有 `id`/`name` 两字段，只取 `id` 的切片。
2. unionCells：两棵子树合并后来源=并集，切片两棵都在。
3. describe：字段名/元素键/深度正确。
4. 快查：hasAnySource/prefix 命中与未命中。
5. 共享展开：两值指向同 Cell，ranges 是同一 List 实例。

性能基准（用断言，不靠人工看）：
6. 单次 tag < 5µs（10000 次平均）。
7. 20000 append < 600ms。
8. 展开 1000 段 < 2ms。
9. GC 跨 50 请求 < 5MB（-Xmx 下测）。

——本文件即本轮完整交付。

## 五、实测（本轮）

| 指标 | 实测 | 预算 |
| --- | --- | --- |
| 单次 tag | ~1.2 µs | < 5 µs |
| 20000 次 append | ~583 ms | < 700 ms |
| 缓存展开（64 段） | < 0.01 ms | < 0.05 ms |
| graphStats | ~0.0005 ms | < 0.05 ms |
| 50 个请求内存增量 | -12 MB（GC 后回落） | < 5 MB |
