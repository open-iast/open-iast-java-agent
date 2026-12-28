# 开发约定（本仓库）

本文件是本仓库（open-iast-java-agent）的强制约定，优先于任何默认做法。改动本项目前先读
`docs/weaver-girl-integration.md` 与 `docs/architecture.md`。

## 一、切面底座固定用 weaver-girl，本仓库不自建切面能力

这是本产品最基本的分工，不允许偏离：

- **不自己实现字节码拦截**：不引入、不 shaded ByteBuddy，不写 `AgentBuilder`、不写
  advice 内联逻辑、不实现自己的 `ClassFileTransformer` 引擎。需要新的切点时，先问"底座的
  注册表/插件机制能不能表达"；能就用注册表，不能才用底座提供的
  `PluginContext.registerTransformer` 逃生口（ASM 改字节码可以，但只前置调用、不改类形状）。
- **不依赖 `weaver-girl-core`**：所有模块只依赖 `weaver-girl-api`（`provided` scope）。
  产品插件只编译这一份契约；`weaver-girl-core` 是底座内部，插件碰它会随版本漂移。
- **不重新打包底座**：发布物里不带 `weaver-girl-agent.jar` 或底座的能力 jar。运行时是
  `-javaagent:weaver-girl-agent.jar=plugins=<dir>`，本仓库的插件 jar 放进同一个 `<dir>`。
- **复用底座已有的污点引擎**：`Taint`（scope/tag/untaint/propagate/sink）、
  `TaintPropagation`、`TaintFindings`、`HttpSourceCapture`、`SqlExecutionSink`、
  `CommandExecutionSink`、`TaintSanitizerInterceptor`、`Taint.wrap`。
  **不重复实现**请求 scope、切片传播、线程手递、字符串拼接改写——这些底座都有。
  `taint=true` 负责 JDK 字符串/StringBuilder/进程的传播。
- **产品侧只做产品层**：规则/源汇 DSL、finding 的规则 id/严重级、源汇覆盖、上报策略。
  这是底座 `docs/positioning.md` 的定位表给 IAST 划的那一半。

判断标准：一个新能力如果"每个产品都需要"（拦截、上下文、隔离、导出管线），它属于底座；
如果"某个产品才需要"（规则包、严重级、阻断策略），它属于本仓库。放错边界的代码要挪。

## 二、两个类加载器铁律（2026-11-29 实测定下）

weaver-girl 把插件装进独立 `PluginClassLoader`、把 `TaintBridge`/`TaintPropagation`/
`TaintConcat` append 进 bootstrap。由此两条不可违反：

1. **findings 必须从 `TaintBridge` 的 `SinkObserver` 读，不要用
   `InterceptorEventPublisher` 的 listener。** publisher 每个类加载器各一份，在 publisher
   上注册的 listener 会看到 `request`/`trace` 事件却收不到 `iast-finding`（实测）。正确接法：
   `TaintBridge.addObserver(TaintBridge.SinkObserver)`——它一定收到所有 sink。
2. **每个插件 jar 必须自包含。** 插件看不到别的插件 jar 的类。collector 若引用 core 的
   `OpenIAST` 就会 `NoClassDefFoundError`；跨插件协作只走 `weaver-girl-api` 的公共类
   （`plugin.exports` + `PluginServices`），或者干脆各自携带所需数据。
   织入进应用类的字节码只能调 `Taint`（bootstrap/父加载器可见），**不能调产品自己的类**。

## 二·五、与参考实现 DongTai 的关系（2026-11-29 审计）

HXSecurity 的 `DongTai-agent-java` 是同目标 IAST，但**自建切面引擎**（自写
`IastClassFileTransformer`、`SpyDispatcherImpl`、`PluginRegister`）——正是本仓库禁止的做法。
它的**产品层**值得对标并借鉴模型（不是代码）：`policy` 的 `SourceNode/SinkNode/PropagatorNode/
ValidatorNode`、`TaintPosition`（`O`/`R`/`P<n>`）、`VulnType`（22 种，17 种 tracked）。
我们已经落地了 `TaintPosition` 与对齐的 sink catalogue；其余 gap 见
`docs/capability-audit.md`。**审计任何"新切面"时先问：DongTai 是自建还是用它的底座？我们只学它的产品层模型，绝不学它自建引擎。**

## 三、规则是数据，不是拦截器代码

新的源/汇/净化能力优先写成 `config/*.yml` 里的一条规则（`rules.md` 有全部字段），让
`RulePackLoader` 加载、core 插件映射成 interceptor。只有规则表达不了的（例如需要
"调用前"语义的汇）才写代码，且走 `sensor: true`。

## 四、构建与验证

- 改 `core`/`common` 后要 `mvn -o clean package`：增量 `install` 时 shade 插件有时不重新
  生成 agent jar，会拿旧字节码去跑，产生误导性的"没生效/找不到类"。
- 交付前必须**实际跑通**：`mvn -o clean install` 全绿 + `./run-demo.sh` 起靶场，用
  `/search?q=1' OR '1'='1`、`/greet?name=%3Cscript%3E`、`/exec?cmd=id` 验证三种 finding
  都写进 `target/open-iast-findings.jsonl`。
- 离线环境用 `mvn -o`；但**必须同时覆盖底座坐标**
  `-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0`
  （根 pom 默认走 JitPack 坐标 `com.github.weaver-girl.weaver-girl:*:v1.2.0`，不覆盖就
  在离线模式下解析不到本地 `~/.m2` 里那份构件）。改动底座后要在底座仓库重新 `install`。

## 五、代码风格

Java 8 目标（`<release>8</release>`）。注释写"为什么"，不写"是什么"；公开 API 写 javadoc。
测试用 JUnit 5，共享行为用底座 `weaver-girl-testkit`（`PluginTestHarness`）在进程内挂
agent 织入，避免只测不织的空转用例。
