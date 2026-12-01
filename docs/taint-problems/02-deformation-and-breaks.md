# 问题二：变形与断链（deformation & breaks）

> 一句话：数据经过传播、传递、变形后，污点"传着传着就丢了/就偏了"，链路断开。

## 一、现象

| 现象 | 例子 | 结果 |
| --- | --- | --- |
| 方法边界断链 | 请求值 → 应用 `mapper()` → 返回值再进 SQL | 底座看不到应用方法内部，0 报 |
| 变形断链 | `String.format("%s", q)` 后进 SQL | 结果偏移不可映射，无 advice → 0 报 |
| 分散断链 | `q.split(",")` 后面的片段 | 载荷落在后续片段，前片段带标、后片段丢 |
| 跨线程断链 | 提交到线程池后处理 | worker 线程没有请求 scope |
| 跨服务断链 | HTTP 到另一服务 | 下游只是普通 String |
| 反射/序列化断链 | JSON 反序列化进 DTO、反射 set 字段 | 对象上的标不落到字段 |

以及"偏"：`trim/大小写/解码` 后偏移漂移，报出来的 `[start,end)` 指向错误字符——报告**看起来对、
其实错**，比丢更隐蔽。

## 二、根因

1. **没有显式"变形语义"**：底座只对少数 JDK 方法有 advice；应用自己的变形（模板渲染、加解密、
   编码）无从得知是"保留语义"还是"清除污点"。
2. **偏移映射函数不可用**：变形后的字符不来自原偏移，精确切片在数学上不存在；只能选择"整值"
   或"放弃"。
3. **传播边界未建模**：方法、线程、服务、序列化都是"引用/值离开当前上下文"的边界，需要**显式
   搬运**（手递、入库、生成头、写配方的间接口子），底座默认不搬运。

关键洞察：断链**不等于**"该报的没报"，而是"该传播的上下文被某个边界吞掉了"。所以要按**边界类型**
分别建模，而不是逐方法打补丁。

## 三、可解空间

### 3.1 变形处：三种降级策略（绝不清空）

| 策略 | 语义 | 适用 |
| --- | --- | --- |
| `PROPAGATE` | 结果整体继承输入的所有源 | format/模板/序列化等"重建文本" |
| `SANITIZE` | 结果清除标记 | 校验、类型化 id、可信编码 |
| `STALE` | 保留"被污染"，清掉过期偏移（改为整值） | 截断/正则重组/偏移已无意义的归一化 |

核心原则：**精确度可以降级，`tainted-ness` 不可丢。** 这与"问题一"的有界影子同一哲学。

### 3.2 边界处：显式搬运

| 边界 | 搬运机制 | 状态 |
| --- | --- | --- |
| 应用方法 | `PROPAGATOR` 规则（positions→targets） | ✅ |
| 应用方法入参→返回、字段、容器、bean | 同上（`F:`/`R`/`P<n>`） | ✅ |
| 线程 | 底座 `Taint.wrap` + executor advice | ✅ |
| 自定义线程/回调 | `captureContext/restoreContext` | ✅ 手动 |
| 跨服务 HTTP | `x-open-iast-taint` 摘要头 + `CrossServiceTaint` | ✅ |
| 消息队列 | 同摘要头思路（生产/消费拦截） | ⏳ |
| 缓存/文件 | 持久化边界，天然断 | ⏳（可加显式标注） |

### 3.3 变形操作自动补 advice（已做一部分）

底座已补 `format`/`split`；仍缺的候选：`String.intern`、`StringJoiner`、`String.format` 的
`Locale` 重载（已覆盖签名）、`MessageFormat`、正则 `Pattern/Matcher` 结果、`Base64`、`URLDecoder`
（这些其实**解码即重新暴露**，应整值重标）。

## 四、我们的选择与取舍

### 4.1 变形 advice 用"过近似"（已落地，底座）

`format` → 整值继承所有参数所有源；`split` → 每片段整体继承 receiver 源。**宁可多标，绝不漏标**。
代价：只含干净片段的 split 结果也会被标（误报风险），接受。

### 4.2 变形边界显式化（已落地，产品 `core/TransformTaint`）

提供 `PROPAGATE`/`SANITIZE`/`STALE` 三档，规则包可命名某方法属于哪一档；`keepAsStaleSpan`
把"污染但偏移失效"的值收敛成整值标记。实测：demo `/format`、`/split` 此前 0 报、现检索到并报出。

### 4.3 方法边界用规则而非引擎（已落地）

应用方法内部不织入，靠 `PROPAGATOR` 规则声明 `positions→targets`；这避免"为每个框架写 advice"
的工程量爆炸，把语义交给规则包。

## 五、还没解决的（待设计）

1. **反射/序列化自动传播**：目前依赖 proprietest 规则显式声明；理想是对 `ObjectMapper`、
   `BeanUtils.copyProperties`、`JSON.parseObject` 自动整值/字段级传播。
2. **集合遍历的精确性**：`for (x : taintedList)` 的元素目前靠写入时整体标（够用但偏宽）。
3. **解码类整值重标**：`Base64/decode/URLDecoder` 应自动把解码结果整值标注（尚未补 advice）。
4. **跨消息队列**：生产端把摘要写进消息头/属性，消费端恢复（与 `CrossServiceTaint` 同构）。
5. **断链检测（自检）**：当一条链路在 sink 处没命中，但上游确实有源，系统能否"提示可能断链"
   （例如打了 source 却从未出现在任何 sink 的统计）——这是可观测性层面的补漏。

## 六、与问题一的联合约束（重要）

- **整值上的"源集合"是断链的保证**，切片配方只是精度增强、可丢；
- 变形降级、区间合并**都不允许清空源集合**；
- 按需切片（问题一的 5.2）若实现，必须保证"即使配方损坏，整值源集合仍在"。

## 七、已落地验证

- 底座 `TaintPropagationTest`（format/split 相关）与全量 1496 测试通过；
- 产品 `TransformTaintTest`（PROPAGATE/STALE/SANITIZE、按包含重映射）；
- demo `/format`、`/split` E2E 命中 SQL sink；跨服务 `/svc-a→/svc-b` source 出现上游标签。

## 八、下一步

1. `07-decode-repropagate.md`：Base64/URLDecoder/Jackson 的整值重标与字段级传播。
2. `08-message-queue.md`：用摘要头/属性搬运跨 MQ 污点。
3. `09-chain-health.md`：断链自检（source 到 sink 的覆盖率可观测）。
