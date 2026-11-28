# 基于 Weaver-Girl 的 IAST 改造说明

本文是 `open-iast-java-agent` 的总纲：说明为什么这个 IAST 产品不自建切面能力、底座
由 `~/github/weaver-girl` 提供、以及产品层在本仓库里分成哪几块。模块细节见
[`docs/architecture.md`](docs/architecture.md)，运行方式见
[`docs/getting-started.md`](docs/getting-started.md)，规则配置见
[`docs/rules.md`](docs/rules.md)。

## 1. 决策：底座用 Weaver-Girl，本仓库只做 IAST 产品

### 1.1 Weaver-Girl 的定位就是这个底座

Weaver-Girl 自己的定位文档（`weaver-girl/docs/positioning.md`）把它定义为 **hook base**，
并列出了它在同一底座上能承载的产品，其中 IAST 一行写的是：

> | IAST | Source/sink rules, findings, reporting policy | Taint data flow, method/field/catch
> interception, event export |

也就是说，「源/汇规则、findings、上报策略」是产品要做的事；「污点数据流、方法/字段/异常
拦截、事件导出」是底座已经提供的事。`weaver-girl/docs/ant-aspect-base-decision.md` 又按
T/TAF 162—2023《移动应用安全平行切面技术指南》的分工确定了底座与管控的边界：底座负责
配置读取、切点植入、数据上报、模块加载，场景处理（例如 IAST 的规则）属于切面应用。
本仓库就是那个「切面应用」，Weaver-Girl 就是那个「切面底座」。

因此 **本仓库不实现任何切面能力**：

- 不引入、不 shaded ByteBuddy，不自建 `ClassFileTransformer` / Advice；
- 不改写 `java.*` 的字节码（JDK 字符串传播由底座的 `taint=true` 负责）；
- 不重新打包 `weaver-girl-agent`，发布物里也不带它——运行时是
  `-javaagent:weaver-girl-agent.jar=plugins/<dir>`，本仓库的插件 jar 放进同一个
  `<dir>`。

所有产品能力都通过底座的**插件机制**接入：一个 `WeaverPlugin` 实现、一个
`META-INF/services` 文件、一个 `META-INF/weaver-girl-plugin.properties`，只编译依赖
`weaver-girl-api`（`provided` scope）。

### 1.2 底座已经把「引擎的一半」做好了

`weaver-girl/docs/taint-iast-capability-audit.md` 记录了一次审计，结论是底座已经具备
IAST 引擎的一半，本仓库要做的只是另一半。已有的部分直接复用，不重复实现：

| 底座能力 | 入口 | 本仓库怎么用 |
| --- | --- | --- |
| 请求级污点 scope | `Taint.openScope()` / `closeScope()` | 由 servlet 插件在其拦截器里开/关；产品只在该 scope 内工作 |
| HTTP 源捕获 | `HttpSourceCapture.captureRequest(request)` | servlet 插件已捕获参数/头/cookie/URI/path/query；产品补请求体、JSON |
| 切片级传播 | `TaintPropagation` + `taint=true` 的 JDK advice | 直接复用，含 Java 9+ `invokedynamic` 拼接改写 |
| 污点标签 | `Taint.tag/isTainted/sources/ranges` | 规则命中判定读这些标签 |
| 汇点判定 | `Taint.sink(kind, values...)` | 产品新增的汇点全部走这一个入口 |
| 内置汇 | `SqlExecutionSink`（JDBC 插件）、`CommandExecutionSink`（JDK advice） | 直接复用，规则只需声明 `sink.sql` / `sink.command` |
| 净化器 | `Taint.untaint` / `TaintSanitizerInterceptor` | 产品按规则配置的净化器注册为拦截器 |
| 线程手递 | `Taint.wrap` + 底座对线程池的包装 | 直接复用，不补 |
| findings 事件 | `TaintFindings` → `InterceptorEvent` (`iast-finding`) | 产品在监听器里把它升级为带规则 id/严重级的 finding |
| 插件生命周期 / 类隔离 | `WeaverPlugin`、`PluginContext`、`plugins/` 目录 | 产品插件的装载路径，底座负责隔离与热加载 |
| 事件导出 | `DataExporter`、`InterceptorEventListener`、`/events` REST | 产品 finding 走同一条导出路径 |

### 1.3 底座明确留白的部分，就是本仓库的工作

审计文档的「Remaining gaps」逐条对应本仓库的产品模块：

1. **没有规则/源/汇注册表与 DSL** → `core` 的 `RuleRegistry` + `rules.yml` 数据化规则；
2. **源只到 servlet 信封**（无请求体、multipart、JSON/XML 绑定）→ `iast-api` 的
   `SourceEntry` 模型 + `core` 的 HTTP body/JSON 源 + servlet-parameter 桥；
3. **汇只有 SQL 与进程执行** → `iast-api` 的 `SinkEntry` 模型 + `core` 的响应写（XSS）、
   SSRF/URL、模板、路径穿越、反序列化、JNDI/LDAP 汇；
4. **整结果传播粗** → 不轮子重造，规则标注 `precision: whole` 即可；
5. **finding 无规则 id/严重级/置信度** → `Finding` 模型 + `FindingBridge` 分级；
6. **成本 JVM 级永久** → 由底座 `taint=true` 控制；产品只在 `enabled=true` 时注册汇；
7. **身份存储的别名注意事项** → 在规则里用净化器压误报；
8. **线程手递** → 直接复用底座。

## 2. 模块划分

```
open-iast-java-agent
├── common        纯模型与工具：Finding / SourceEntry / SinkEntry / Rule / RulePackLoader
├── iast-api      产品对外契约：OpenIAST 静态门面 + 规则装配，其它产品的插件可依赖
├── core          唯一的 WeaverPlugin：规则装配、源/汇拦截器、finding 分级、报告
├── agent         把 core 打成可放入 plugins/ 的插件 jar（SPI + capabilities）
├── collector     可选的报告导出器（JSON 文件导出）
└── modules       runnable demo：内嵌 Jetty + H2 的漏洞靶场 + 启动脚本
```

依赖方向严格单向：`core → iast-api → common`，`agent` 只依赖 `core`，`collector` 依赖
`iast-api` 与 `common`。任何模块都不依赖 `weaver-girl-core`（那是底座内部，插件不该碰），
只依赖 `weaver-girl-api`。

## 3. 运行时长什么样

```
java -javaagent:weaver-girl-agent.jar=plugins=/path/to/iast-plugins,taint=true \
     -jar vulnerable-app.jar
```

`plugins/` 目录里至少有：

```
weaver-girl-plugin-servlet.jar     # 底座：开 scope、捕获 HTTP 源
weaver-girl-plugin-jdbc.jar        # 底座：SQL 汇
weaver-girl-runtime-taint.jar      # 底座：JDK 字符串传播
weaver-girl-runtime-json-events.jar# 底座：事件 JSON 导出（可选）
open-iast-core-<ver>.jar           # 本仓库：规则与 findBy 源/汇
```

本仓库的插件名是 `open-iast`，配置项统一前缀 `plugins.open-iast.*`，也可以写成
`-Dweavergirl.plugin.open-iast.<key>`。
