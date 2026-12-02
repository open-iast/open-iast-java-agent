# 执行子图（Execution Subgraph）：把一次接口执行摘成一张图

> 用户的核心判断：**程序运行是一张巨大的有向图**，污点传播本质上是从中**摘出一个子图**——
> 一次接口执行 = 子图；子图里有若干子链路（source→propagator→sink）。
>
> **已实现（store 68 测试全绿）**：`Trace`（执行子图句柄）+ `Flow`（一条 source→sink 链路）
> + `Store.beginTrace/endTrace/trace`。顺带修复一个真实 bug：expand 的"未标记前缀"导致 append
> 偏移错位（曾把 `[3,6)` 算成 `[0,6)`）。
>
> 本文件把这层抽象定死并落到 `store/`：`Trace`（一次执行/子图容器）→ `Flow`（一条污点链路）
> → `Cell`（节点）。目前已实现（见 §5）。

## 一、四层图的关系（自顶向下）

```
程序（全宇宙的图）            不建模；它是概念边界
 └── Trace 执行子图          一次 HTTP 请求 / 一次调用链 = 一个 Scope 里的一整张图
      ├── Flow 链路          一条 source→…→sink 的路径（子图里的一条"线"）
      │    └── Cell 节点     值形态（append/subset/encode…）
      │         └── Source   来源 + 标签
      └── 其他孤立节点        未到 sink 的中间值（预算/检查点回收）
```

- **Trace** = 一次接口执行的完整子图。它拥有 nodes/roots/edges 的统计与生命周期，是"摘出来的
  那一张图"。
- **Flow** = 子图里的一条**污点链路**：从某个 source 节点出发、沿传播边走到某个 sink 节点。
  它是"我们关心的子链路"，是多条时 sink 报告的单元。
- **Cell/Source** = 图上的节点/属性（已有，见 03–06）。

## 二、为什么要显式"Trace/Flow"，而不是只靠 Scope

| 只靠 Scope（现状） | 显式 Trace/Flow（升级） |
| --- | --- |
| 一次请求一张图，但没有身份 | Trace 有 id、开始/结束时间、请求元信息 |
| "哪些值最终到了 sink"要事后再算 | Flow 在 sink 命中时就登记，O(1) |
| 子图边界=closeScope，粗 | Trace 可 checkpoint / 可导出子图 / 可跨请求合并 |
| 没有"链路"概念，报告只有单点 finding | Flow 给出 source→sink 的完整路径与中间变形 |

## 三、API 设计（在 Store 之上，不替换它）

```java
Trace trace = Store.beginTrace(String name);     // 一次接口执行开始
  trace.source(value, "http.parameter:q");       // 记录一个 source 节点（>= Store.tag）
  trace.propagate(...);                          // 传播 = Store.append/... 的包装
  trace.sink("sql", value);                      // 记录一条 Flow：value 的链路命中 sql
  trace.subgraphStats();                         // 这张子图的节点/边/深度
Trace ended = Store.endTrace(trace);             // 关闭，得到可读的 Trace
```

- `beginTrace/endTrace` 共享 Scope：Trace 是 Scope 的"命名句柄 + 观测面"，不是第二个存储。
- `trace.sink(kind, value)` 生成一个 `Flow`（记录：sink kind、Cell、来源、变形路径），
  并以 O(1) 存入 Trace。它对外提供"这条链路"的完整视图（`Provenance` + sources）。
- 一个 Trace 可以有多个 Flow（多次 sink）。一个请求也可有多个 Trace（多阶段）。

## 四、生命周期

- Trace 与 Scope 同生命周期（`endTrace` 不关 Scope，只摘下这张图的句柄）。
- `trace.checkpoint()` 在子图内跑 GC 检查点（复用 CellPool.checkpoint）。
- `trace.export()` 用 `GraphCodec` 把**这张子图**序列化（跨进程/落盘）。
- Trace 结束时的 Flow 列表就是"这次接口执行摘出来的所有污点链路"。

## 五、实现（已落地）

- `Trace`：id/name/startMs/statistics（nodes/edges/roots）/flows；`source/propagate/sink/
  checkpoint/subgraphStats/export`。
- `Flow`：sinkKind + Cell + sources/labels + provenance + ranges（懒计算）。
- `Store.beginTrace/endTrace`：Scope 持有当前 Trace；`Store.trace()` 取当前。
- 测试：一次执行两条链路（sql/xss）、sink 记录 O(1)、子图导出/导入、checkpoint 回收、
  统计正确、多 trace 隔离。

——本文件即本轮完整交付。
