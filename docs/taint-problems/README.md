# 污点传播的两类难题（专题）

IAST 的核心是污点传播，而污点传播在工程上真正难啃的只有两类问题——**放大**与**断链**。
它们都发生在"数据经过传播/传递/变形"之后，且都源自同一个根本矛盾：

> 污点必须**精确到字符/切片**（否则报告不可用、误报多），
> 但精确度在每次 concat、每次方法传递、每次变形操作上都要**付出代价**（存储、计算、正确性）。

传统实现（DongTai 一类）大多停在"要么全值标记、要么放弃精确"，所以在长请求、复杂变形下
要么爆炸、要么漏报。这个专题文件的目标是把这两个问题**拆到可逐个攻克的子问题**，记录取舍与
已落地的部分，后续细节都在本目录里扩展。

## 目录约定

```
docs/taint-problems/
  README.md                     本文件：两类问题的总纲、术语、已知取舍
  01-amplification.md           问题一：放大（切片过多/存储与报告膨胀）
  02-deformation-and-breaks.md  问题二：变形与断链（污点在传递/变形处丢失）
  03-storage-engine.md         核心：引用式存储引擎完整实现（节点图 + 结构共享 + 按需展开）
  04-storage-abstract-upgrade.md 抽象升级：逻辑值层 + 结构污点 + 标签随传播 + 语义算子
  05-graph-storage-gc.md       图式存储 + 引用计数 GC（弱索引/引用计数/检查点/分代/预算熔断）
  06-store-extensions.md       查询/子图/合并 + 性能护栏（断言式基准）
  07-execution-subgraph.md     执行子图：一次接口执行摘成一张图（Trace + Flow）
  10-derived-values.md          原始值压成比特后的传播（数字/字符/数组槽/reader 往返）
  (后续：04-xxx.md 每解决一个子问题新增一篇)
```

## 术语

| 术语 | 含义 |
| --- | --- |
| **切片（slice/range）** | 一个值上 `[start,end)` 的一段字符 + 一个来源标签 |
| **污点影子（shadow）** | 某个值当前挂着的切片集合；越精确 = 切片越多 |
| **放大（amplification）** | 影子随传播次数增长，超出需要；表现为切片数爆炸、内存/CPU 涨、报告被灌爆 |
| **变形（deformation）** | 重建字符串使原偏移不再可映射的操作：format/split/解码/归一化/序列化 |
| **断链（break）** | 污点在某一步"消失"：变形无 advice、方法边界不传播、序列化/反射丢失 |
| **过近似（over-approx）** | 用"整值标记"替代精确切片：不漏报，但可能误报 |
| **降级（degrade）** | 精确度下降而"是否污染"不变的安全边界 |

## 为什么不能用 ASan 的原样解法

ASan 的"影子"是**每个内存字节定长**（1 byte 标 1 byte 内存），放大不存在；它的价值在
"越界检测"，不追踪值语义。而污点追踪的影子是**变长的字符区间集合**，且要跨方法、跨线程、
跨服务传播——所以 ASan 能给的只是**思路**（有界影子、origin 链截断、宁可整块标记），
不是现成代码。见 [01-amplification.md](01-amplification.md) 里对 ASan/DFSan/MSan 的对照。

## 两类问题的关系（重要）

放大和断链看似相反，其实是**同一根杠杆的两端**：

- 为了**防断链**，实现会倾向"多打标记、整值继承"→ 放大更严重；
- 为了**防放大**，实现会倾向"少存切片、合并裁剪"→ 更容易断链/丢精度。

所以正确的做法不是分别调参，而是**分层设计**：

1. **传播层**只保证"是否被打上"（tainted-ness）永不丢——这是断链防线；
2. **兴趣层**（报告、研判）再决定"切片要不要这么细"——这是放大防线；
3. 变形处用**显式边界策略**（PROPAGATE/SANITIZE/STALE）把"精确"降级成"整值"，但绝不清空。

这两条已经在代码里落地，详见各子文档的"已落地"小节。

## 状态总览

| 子问题 | 状态 | 落在哪 |
| --- | --- | --- |
| 区间放大：同源折叠（每次 add 都把相接同源并成一段） | ✅ 底座 `TaintBridge.foldSameSource` | [01](01-amplification.md) |
| 区间放大：有界影子（每值 ≤64 段，多源超限按宽裁剪） | ✅ 底座 `TaintBridge.coalesce` | [01](01-amplification.md) |
| 区间代数（合并/预算/覆盖率） | ✅ 产品 `common/Slices` | [01](01-amplification.md) |
| 报告放大：整值 sink 合并为一条并加宽 span | ✅ `FindingReporter`/`FindingStore.replace` | [01](01-amplification.md) |
| 导出放大：跨请求按 `(trace,sink,source,调用点)` 去重 | ✅ collector | [01](01-amplification.md) |
| 变形断链：format/split 整值继承 | ✅ 底座 advice | [02](02-deformation-and-breaks.md) |
| 变形边界策略：PROPAGATE/SANITIZE/STALE | ✅ 产品 `core/TransformTaint` | [02](02-deformation-and-breaks.md) |
| 放大：**存储引擎已实现**（Cell 引用图 + 位集来源共享 + 按需展开 + 图编解码） | ✅ `store/` 模块 | [03](03-storage-engine.md) |
| 抽象升级：逻辑值/结构污点/标签/语义算子 | ✅ `store/` | [04](04-storage-abstract-upgrade.md) |
| 图式存储 + GC：引用计数/检查点/分代/预算熔断 | ✅ `store/` | [05](05-graph-storage-gc.md) |
| 查询/子图/合并 + 性能护栏 | ✅ `store/` | [06](06-store-extensions.md) |
| 执行子图 Trace + 链路 Flow | ✅ `store/`（68 测试） | [07](07-execution-subgraph.md) |
| 放大：按需切片（只在 sink 处还原精确度） | ✅ `Expander` 展开缓存 | [03](03-storage-engine.md) |
| 放大：指纹化来源（同源合并、来源去重） | ⏳ 待设计 | [01](01-amplification.md) |
| 断链：反射/序列化/集合遍历的自动传播 | ⏳ 待设计 | [02](02-deformation-and-breaks.md) |
| 断链：跨消息队列/缓存 | ⏳ 待设计 | [02](02-deformation-and-breaks.md) |

## 写作约定

- 每篇固定结构：**现象 → 根因 → 可解空间（含对照方案）→ 我们的选择与取舍 → 已落地 → 待办**。
- 数字要能复现：给出测量脚本/用例，而不是"感觉会涨"。
- 只说"为什么这么选"，不写"是什么"（代码是什么看源码）。
