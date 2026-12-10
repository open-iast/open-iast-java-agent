# 切面能力审计：逐 case 确认全部基于 Weaver-Girl

本文件逐 case 确认本仓库每一个切面能力都由 weaver-girl 底座实现，没有自建切面引擎；
并在末尾对照 HXSecurity DongTai-agent-java 的能力，列出产品层的完善方向。

## 一、逐 case：我们的切入点

一个切入点＝"在某处插代码"。本仓库只有下面这些，逐个看它由谁提供：

| # | 切面能力 | 代码位置 | 由谁实现 | 是否自建 |
| --- | --- | --- | --- | --- |
| 1 | 方法拦截器分发（before/after/around/onException） | `SourceInterceptor`、`SinkInterceptor` 实现 `weavergirl.api.interceptor.Interceptor` | 底座 `InterceptorRegistry` + `WeaveTransformer` 的 ByteBuddy advice | 否：我们只实现回调接口 |
| 2 | 拦截器注册与点匹配 | `OpenIastPlugin.registerInterceptors` → `registry.register(InterceptorDefinition)` | 底座 `DefaultInterceptorRegistry` | 否 |
| 3 | 插件生命周期（init/isEnabled/register/destroy） | `OpenIastPlugin extends AbstractPlugin` | 底座 `PluginLoader` + `AbstractPlugin` | 否 |
| 4 | 类的字节码织入（通用方法/构造/字段/异常块） | 由 `InterceptorDefinition` 驱动 | 底座 `WeaverTransformer`（ByteBuddy + ASM） | 否：我们一行字节码都不写 |
| 5 | 请求级污点 scope | 无（我们只用 `Taint`） | 底座 servlet 插件 `Taint.openScope/closeScope` | 否 |
| 6 | HTTP 源捕获（参数/头/cookie/URI/path/query） | 无 | 底座 `HttpSourceCapture`（servlet 插件调用） | 否 |
| 7 | 污点标签与传播（切片级、StringBuilder、invokedynamic 拼接） | 无 | 底座 `Taint`/`TaintPropagation`/`TaintConcat` + `taint=true` 的 JDK advice | 否 |
| 8 | 线程手递（线程池、CompletableFuture、schedule） | 无 | 底座 `Taint.wrap` + executor advice | 否 |
| 9 | 内置 SQL 汇 | 无（规则声明 `sink.sql`） | 底座 jdbc 插件 `SqlExecutionSink` | 否 |
| 10 | 内置命令执行汇 | 无（规则声明 `sink.command-execution`） | 底座 `taint=true` 的 `Runtime.exec`/`ProcessBuilder.start` advice | 否 |
| 11 | 净化（`Taint.untaint` / `TaintSanitizerInterceptor`） | `TaintSanitizerInterceptor.returnValue()` | 底座 api | 否 |
| 12 | findings 事件出口 | 无（产品只订阅） | 底座 `TaintBridge`（bootstrap 共享）的 `SinkObserver` + `InterceptorEventPublisher` | 否 |
| 13 | **sensor 织入**（前置 `Taint.sink` 调用） | `SinkSensors`（2026-12-09 起；自写 `SensorTransformer` 已删除） | **底座注册表** `PluginContext.registerSinkSensor` / `registerCallSiteSensor` | 否：产品一行字节码都不写 |
| 14 | 导出（JSONL） | `CollectorPlugin` | 底座 `TaintBridge` observer + 自有写文件 | 切面来自底座，写文件是纯 IO |

**结论：没有一个切面能力是自建的。** 曾经"直接接触字节码"的 `SensorTransformer` 已在
2026-12-09 迁移中删除，改为底座注册表（`SinkSensors`）：
- sensor / callSite 两类声明都交给 `PluginContext.registerSinkSensor` / `registerCallSiteSensor`；
- 织入、重织入、类过滤、生命周期全部由底座负责；
- 本仓库因此不再持有任何 `ClassFileTransformer`、没有 `AgentBuilder`、没有 ASM 编辑。
（`core` 仍依赖 ASM，仅用于 `SpringRouteCollector` 读取注解——collector 模块，属纯读不写。）

## 二、底座依赖的边界核查

`grep` 全部源码对 weaver-girl 的引用：

| 引用 | 数量 | 属于 |
| --- | --- | --- |
| `weavergirl.api.taint.*` | 19 | 公共契约 ✅ |
| `weavergirl.api.interceptor.*` | 9 | 公共契约 ✅ |
| `weavergirl.api.plugin.*` | 8 | 公共契约 ✅ |
| `weavergirl.api.tracing.*` | 4 | 公共契约 ✅ |
| `weavergirl.api.registry.*` | 4 | 公共契约 ✅ |
| `weavergirl.api.matcher/pointcut` | 3 | 公共契约 ✅ |
| `weavergirl.testkit` | 1 | 测试专用 ✅ |
| `weavergirl.plugins.` / `weavergirl.core.` | 4 | **仅是类名比较的字符串常量**（callerFrame 过滤用），不 import、不调用 ✅ |

所有 pom 只依赖 `weaver-girl-api`（provided），无一处依赖 `weaver-girl-core`；无 ByteBuddy/AgentBuilder 引用。

## 三、对照 HXSecurity DongTai-agent-java

DongTai 是同目标的 Java IAST 参考实现。它的**架构与我们的约定相反，正好印证我们的选择**：

- 它**自建切面引擎**：`IastClassFileTransformer`（自写 `ClassFileTransformer`）、`ClassContext`、
  `IastClassDiagram`、`PluginRegister`、`SpyDispatcherImpl`（854 行分派器）、自管 ASM 字节码改写。
  这正是本仓库约定**禁止**的做法——它把底座和应用焊死在一起。
- 它的**产品层**正是我们要对的标：
  - **策略模型（policy）**：`SourceNode`/`SinkNode`/`PropagatorNode`/`ValidatorNode`，
    每个节点用 `TaintPosition` 精确表达位置——`O`（对象本身）、`R`（返回值）、
    `P1/P2…`（第几个参数，1-based），且 source/target 是**有序集合**（按优先级取第一个）。
  - **策略来源**：JSON（`PolicyBuilder.fetchFromFile`/`fetchFromServer`），从服务端或文件下发。
  - **漏洞类型 `VulnType`**：22 种，`tracked=true` 的 17 种：
    reflected-xss、sql-injection、**hql-injection、ldap-injection、cmd-injection、xpath-injection、
    path-traversal、xxe、jndi-injection、nosql-injection、smtp-injection、el-injection、
    reflection-injection、ssrf、file-write、redos、unvalidated-redirect**。
  - **检查器**：`vulscan/dynamic/`（`SinkChecker`、`SinkSourceChecker`、`PathTraversalCheck`、
    `SSRFSourceCheck`、`UnvalidatedRedirectCheck`、`FastjsonCheck`、`QLExpressCheck`…）与
    `vulscan/normal/`（Cookie/Crypto 类，不走污点）。
  - **dispatch 入口**（硬编码钩子）：HttpServlet/Filter/Feign/Dubbo 的特定 handler 类。

## 四、我们的 gap（对照 DongTai 得出的完善清单）

| gap | 现状 | 完善方向 | 优先级 |
| --- | --- | --- | --- |
| **sink 位置模型** | 只有"检查哪些参数"（参数下标列表）+ 全值匹配 | 引入 `TaintPosition` 式精确位置：对象本身 / 返回值 / 有序参数集，规则可声明 sink 只看第 N 个参数或对象 | 高 |
| **漏洞类型覆盖** | 9 种 sinkKind | 补 hql/xpath/xxe/jndi/nosql/smtp/el/reflection/file-write/redos 到 catalogue（骨架） | 高 |
| **传播器（propagator）** | ✅ 已落地 `PROPAGATOR` 规则：入参→返回值/另一入参/字段/容器，多位置 | — | 完成 |
| **规则含 tag/untag 语义** | 只有 sanitiser 清标记 | 支持 `tags`（打标签）与 `untags`（清标签），可指定源标签 | 中 |
| **dispatch 入口扩展** | 只依赖底座 servlet/jdbc 插件 | Spring MVC、Dubbo、Feign 等入口由底座对应插件负责，产品不重复；但可加产品级 source 规则接管框架 binder | 中 |
| **动态检查器** | 无（全走通用 `Taint.sink`） | 路径穿越/SSRF/重定向需要"看值内容"的检查器（`..`、URL 主机、目标域名白名单） | 中 |
| **策略文件格式** | 自有 YAML，节点类型 `source/sink/sanitizer` | 保持 YAML；但补 `positions`（有序 TaintPosition）、`tags`、`inherit` 字段以对齐能力 | 低 |

## 五、已落地的完善

1. **sink 位置模型升级**：`TaintPosition`（`R`/`O`/`P<n>`），sink 规则可声明有序位置集合；
   `SinkInterceptor` 按位置判定，不再只有全参数布尔。（`common/TaintPosition`，YAML `positions:`）
2. **catalogue 补齐**：加 hql/xpath/xxe/jndi/nosql/smtp/el/reflection/file-write/redos，
   给默认 ruleId/severity。
3. **DongTai 漏洞审查机制（`TAINT_TAG_CHECKS`）**：落地为 `TaintTag` + `VulnTagTable`
   （每种漏洞类型 `[必需标签, 豁免标签]`）+ `TaintTagStore`（per-thread 值标签，随 taint scope
   滚动清理）+ `TaggingSanitizerInterceptor`（净化器打编码标签而非清污点，实现"对 XSS 安全、
   对 SQL 仍危险"）。sink 判定：污点 && 标签通过 && 值级检查通过 才报。
4. **值级检查器（`SinkChecker`，DongTai `SinkSourceChecker` 的产品版）**：path-traversal/file-write
   判"`../`/`..\` 序列或开头绝对路径落在污点切片内"（污点仅覆盖到正常文件名末尾不算穿越），
   ssrf 判"URL 主机在污点切片内"，redirect 判"绝对/协议相对 URL"。三类都已在 demo 靶场
   （`/file`、`/redirect`、`/ssrf`）验证：正常文件名与相对重定向不报，攻击形态报。
5. 全程不碰底座切面：位置/标签/值级判定都在 `SinkInterceptor` 里用底座 `Taint`/`Taint.ranges`；
   织入（sensor）仍只前置 `Taint.sink`；产品 sink 统一走 `Taint.sink` 一条 emit 路径（底座
   publisher + collector observer 各自消费，store 去重防双报）。

### 仍未做（下一轮）

- ~~传播器（propagator）显式规则~~：**已落地** `RuleKind.PROPAGATOR` + `PropagatorInterceptor`，
  支持入参→返回值/另一入参/字段（`F:name`）/容器，见 [taint-engine.md](taint-engine.md)。
- **策略下发**：DongTai 从服务端 `HOOK_PROFILE` 拉策略；我们只读本地 YAML。可加 `fetchFromServer`。
- **dispatch 入口**：Spring MVC / Dubbo / Feign 的入口由底座对应插件负责，产品不重复
  （这是有意的边界，不是缺口）。
- **normal 检查**（Cookie flags、弱随机、弱加密）：不走污点，是独立的一类检查，可后续加。
