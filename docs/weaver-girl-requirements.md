# 切面底座需求：IAST 产品侧（open-iast）的缺口与验收记录

> 提交人：open-iast-java-agent（产品层）　提出于底座提交 `247cfef5`（2026-12-09，`revert(weave)`）
> 复现环境：Corretto 21.0.12，Linux x86_64，离线 Maven，`-javaagent:weaver-girl-agent.jar=plugins=…,taint=true`
> 每条都给出现象 → 最小复现 → 影响 → 期望行为 → 建议落点。**"已实测"与"待确认"严格分开标注。**
>
> **2026-12-10 复核：底座已把 R1–R6 全部实现（工作区未提交），本文件逐条记录复验结果与证据。**
> 复验时注意：源码树与 `~/.m2` 的安装构件必须同步（api/weave/core 缺一不可），否则会读到旧 jar
> 而产生假的"未修复"。本次按模块顺序重装了 api→weave→core→plugins→agent 后才通过。

## 总览

| # | 缺口 | 影响 | 严重度 | 状态 |
|---|---|---|---|---|
| R1 | 定义路径上 `MethodMatcher.byNamePattern` 完全不建计划 | 按方法名正则写的源/汇规则静默不织入 | **阻断** | ✅ **已验证修复**（class file 方法表建精确 plan） |
| R2 | `CallSiteSensor` 织入产生 `VerifyError`，破坏宿主类 | 无法启用 call-site 汇 | **阻断** | ✅ **已验证修复**（`getCommonSuperClass` 不再塌成 `Object`） |
| R3 | 底座 JDBC 插件对 H2 的接口汇不命中；self 对已加载类的 `byInterface` 不织入 | SQL 汇整段失效 | **阻断** | ✅ **已验证修复**（因 R1 修复而恢复；demo 12→13 条含 SQL） |
| R4 | `SinkSensor` 对"注册前已加载"的类不织入 | `sensor: true` 在热点类上失效 | 高 | ✅ **已验证修复**（sensor revision 使 `isStale()` 为真并重织入） |
| R5 | `TaintBridge` 观测在异常路径的重入保护 | 极端场景可栈溢出 | 中 | ✅ **已修复**（`DISPATCH_DEPTH`）；两 source 仍各自报告，未误吞 |
| R6 | self 引擎未在 `getWovenClasses()` 里记录 | 测试无法判断"是否真织入" | 中 | ✅ **已验证修复**（`getWovenClasses()` 汇总 self 的 `WOVEN_CLASSES`） |
| R7 | `StringBuilder.append(char)` 与 `String.charAt` 无 advice | 逐字符重建（`charAt`→`append`）整条断流 | 中 | ✅ **已补（2026-12-10）**：charAt 登记 + append(char) 回标，靶场 #40/#45 0/6→6/6 |

> 结论：**R1–R7 全部闭环；纯传播断流已清零。** 产品侧已完全改用底座官方注册表，不再持有任何 `ClassFileTransformer`；
> demo 在 `engine=self` 与 `engine=agent` 下均产出 13 条 finding（含 `/search`、`/search-by-name`、
> `/format`、`/split`、`/svc-b` 的 SQL 汇），且 `/order-checked`、`/safe-greet` 按设计无报、零 `VerifyError`。

---

## R1．定义路径上方法名正则匹配完全不织入【阻断，已实测】

### 现象
`Pointcut(ClassMatcher.…, MethodMatcher.byNamePattern("execute.*"))` 的规则，对**在 install 之后才加载**的类：方法体从不被织入。精确名 `byName("executeQuery")` 则正常。

### 最小复现（已跑通，干净 classpath）
```java
// 插件注册：
//   A: byName("probe.MyImpl")         + byName("work")       → 命中
//   B: byInterface("probe.MyIface")   + byName("work")       → 命中
//   C: byName("probe.MyImpl")         + byNamePattern("wor.*")  → 不命中 ← bug
//   D: byInterface("probe.MyIface")   + byNamePattern("wor.*")  → 不命中 ← bug
// 之后 loadClass("probe.MyImpl") 并调用 work("x")
```
- `weavergirl.weave.engine=self`（默认）：C/D 不触发
- `-Dweavergirl.weave.engine=agent`：C/D 触发

**同源证据**：底座自带 `JdbcPluginTest#preparedStatementExecutePublishesOneFinding` 在 HEAD 上失败：
`Statement match must cover PreparedStatement once ==> expected:<1> but was:<0>`
——它的插件用的正是 `byInterface(java.sql.Statement)` + `byNamePattern("execute|executeQuery|executeUpdate|executeBatch")`。

### 根因
`weaver-girl-core/.../transformer/SelfWeavePlanner.java` → `emitPlans(...)`：
```java
String named = exactMethodName(methodMatcher); // EXACT_NAME→名字；CONSTRUCTOR→<init>；NAME_PATTERN→null
if (named != null) { …建 Plan…; continue; }
if (loaded != null) appendMatchingMethods(…);      // 只有"已加载"路径会建
else if (mode == MethodWeaver.Mode.FIELD_ACCESSOR) { wildcard plan }
// 定义路径 + NAME_PATTERN → 什么都不建 → plans 为空 → 整个类不被织入
```
回滚 `247cfef5` 删掉了 `completeWithStandardProtocol`，但定义路径的 `NAME_PATTERN` 分支在回滚**之前**同样不存在。

### 影响
产品所有 `methodPattern` 规则、底座 JDBC 插件的 `prepareStatement|createStatement|prepareCall` 在"晚加载"类上整段失效，且无任何日志（`plans.isEmpty()` 返回 `null`，`SelfTransformer` 连 `wovenClasses` 都不记）。

### 期望行为
定义路径也应该能为 `NAME_PATTERN` 建计划。

> **注意权衡**：最省事的实现是 `MethodWeaver.Plan(null, null, …)`（匹配任意方法），但那是
> `247cfef5` 回滚掉的"整类织入"——未织方法每调用一次多付 ~39ns。**能否只按正则的"字面量前缀/后缀"
> 建一个更窄的、名字可判定的集合？** `MethodMatcher` 已有 `literalPrefix` / `literalSuffix`（
> `NAME_PATTERN` 的快速预筛就是用它），但没有暴露。建议：
> 1. 在 `MethodMatcher` 上暴露 `literalPrefix()` / `literalSuffix()`；
> 2. 定义路径按前缀/后缀各建一个 `MethodWeaver.Plan`（仍然 `methodName=null` 时整类织入，
>    但按后缀可进一步收窄到有限名字），或转而让引擎在**定义路径也解析类头 + 方法表**——
>    但定义路径拿不到方法表，只能拿类头。
> 3. 若确实无法收窄，请至少把"整类织入"限制在**规则命中的类**上（而不是全局），并按类数记账，
>    避免像 `247cfef5` 那样对每个类都加一层。
>
> 现实中最常见的正则（`"execute|executeQuery|executeUpdate"`、`"prepareStatement|createStatement"`
> 等）都是**有限枚举**，可以拆成若干条 `EXACT_NAME` plan —— 这是成本最低、语义最准的做法。

**必须加**一条 `LateLoadedNamePatternWeavingTest`（与既有 `LateLoadedInterfaceMatcherWeavingTest`
对称），覆盖"实例方法 + 正则"，并断言只有被正则选中的方法有 hook、同类其它方法字节不变。
### 复验（2026-12-10，✅ 修复）
底座新增 `weaver-girl-weave/.../ClassFileMetadata.java`：定义路径上从 class file 读方法表，
`SelfWeavePlanner.appendMatchingTableMethods` 据此为 `NAME_PATTERN` / `SIGNATURE` / 注解匹配建
**精确的 per-method plan**（不是整类 wildcard），并新增了 `LateLoadedNamePatternWeavingTest`。
我的探针（byName+regex、byInterface+regex 各一条，类晚加载）：

```
A: statement.executeQuery
HIT iface-exact JdbcStatement.executeQuery
HIT iface-regex JdbcStatement.executeQuery
B: connection.prepareStatement
HIT conn-regex JdbcConnection.prepareStatement
```
`engine=self` 与 `engine=agent` 结果一致。

---

## R2．`CallSiteSensor` 织入产生 `VerifyError`，破坏宿主类【阻断，已实测】

### 现象
注册任一 `CallSiteSensor`（如 `java.lang.String.valueOf(Object)` 的调用点）后，被织入类里含 `invokestatic` 的地方字节码非法，类在加载/首次使用时报：
```
java.lang.VerifyError: Bad type on operand stack
  org/h2/message/DbException.<clinit>()V @261: invokestatic
  Reason: Type 'java/lang/Object' (current frame, stack[0]) is not assignable to 'java/lang/Throwable'
```

### 最小复现（已跑通，干净 classpath）
```java
// 插件 init：context.registerCallSiteSensor(sites = [ new CallSite("java.lang.String","valueOf",
//     "(Ljava/lang/Object;)Ljava/lang/String;", "probe-string", new int[]{0}) ]);
// App：DriverManager.getConnection("jdbc:h2:mem:x","sa","")   → 触发 DbException.<clinit>
```
- `engine=self`：`VerifyError`（类加载失败）
- `-Dweavergirl.weave.engine=agent`：正常启动

### 影响
产品无法使用 call-site 汇（`Runtime.exec` / `URL.openConnection` / `InitialDirContext.lookup` 等 JDK/库汇）。这是本产品覆盖"不可织入汇"的唯一官方机制，一旦启用就可能把宿主应用打挂，风险不可接受。

### 期望行为
`CallSiteSensor` 织入后必须通过 JVM 验证；不得让原方法的栈帧类型断言失效；与 `<clinit>`、try/catch、任意 `invokestatic` 共存。

### 建议落点
`weaver-girl-weave/.../CallSiteSinkWeaver.java`：
- 读取用 `ClassReader.EXPAND_FRAMES`；
- 被 park 的每个实参按**真实形参类型**的 `Type.getOpcode(ILOAD)` 重新压栈（而不是一律 `ALOAD`）；`<clinit>` 尤其要按描述符而不是运行期可见类型；
- 加一条 fixture 测试（含 `String.valueOf` + `DbException` 风格 `<clinit>`），断言 self 引擎下 retransform 无 `VerifyError`。
### 复验（2026-12-10，✅ 修复）
根因确认就是 `getCommonSuperClass`：两个相关类型合并成 `Object` 后，下一条 `invokestatic`
要求更窄的类型而验证失败。底座改为 `ClassFileMetadata.commonSuperType(...)`（读 class 文件头，
不加载类），`CallSiteSinkWeaver` 与 `MethodWeaver` 两处都替换，并新增 `CallSiteSinkVerificationTest`。
我的探针（callSite 规则 + 加载 H2 `DbException.<clinit>`）：`before h2` / `after h2` 正常，无 `VerifyError`。
另外 demo 里原先注释掉的 `template-callsite` 规则**已启用并通过**：`/format` 现在同时报
`template-injection`（在调用方 `VulnerableServlet.service` 侧）与 `sql-injection`，全端点零 `VerifyError`。

---

## R3．底座自带 JDBC 插件对 H2 的接口汇普遍不命中【阻断，已实测】

### 现象
`JdbcPlugin` 的两条定义：
- `byInterface("java.sql.Statement")` + `byNamePattern("execute|executeQuery|executeUpdate|executeBatch")`
- `byInterface("java.sql.Connection")` + `byNamePattern("prepareStatement|createStatement|prepareCall")`

在 H2 驱动上，`Statement.executeQuery(sql)` 和 `Connection.prepareStatement(sql)` **都不触发**（`SqlExecutionSink` 无 finding），**两引擎一致**。

### 最小复现（已跑通，干净 classpath，仅 jdbc+taint 插件）
```java
Class.forName("org.h2.Driver");
Connection c = DriverManager.getConnection("jdbc:h2:mem:d","sa","");
Statement s = c.createStatement();
Taint.openScope();
String q = new String("name = 'admin'"); Taint.tag(q, "http.parameter:q");
String sql = "SELECT id FROM users WHERE " + q;
s.executeQuery(sql);          // 期望 FINDING sql / 实际无
c.prepareStatement(sql);      // 期望 FINDING sql / 实际无
```
- `engine=self`：无 finding
- `engine=agent`：无 finding
- 直接 `SqlExecutionSink.observe(sql)`：正常产出 finding（说明汇本身没问题，是织入没命中）
- 换成 `byName("org.h2.jdbc.JdbcStatement")` + `byName("executeQuery")`（精确类名）：**两引擎都命中**（说明是"接口匹配"这一层的问题）

**同源证据**：`JdbcPluginTest#preparedStatementExecutePublishesOneFinding` 在 HEAD 失败，断言 `matched`（`getInterceptorsForClass(proxy 类)`）为空。

### 另一组实测：只有"类在 install 前已加载"时，self 引擎才漏（agent 正常）
用一个只有 `byInterface(java.sql.Connection) + byNamePattern("prepareStatement")` 的探针插件：
```java
Class.forName("org.h2.jdbc.JdbcConnection");  // 让 Connection 实现类在 install 期间就已加载
Class.forName("org.h2.Driver");
Connection c = DriverManager.getConnection(...);
c.prepareStatement("SELECT 1");               // 期望命中
```
- `engine=self`：**不命中**；`engine=agent`：命中。
- 注册表本身能匹配：直调 `DefaultInterceptorRegistry.matchesLoadedClass(byInterface("java.sql.Connection"), JdbcConnection.class)` 与 `matchesHierarchyNames(...)` 都返回 `true`。
- `SelfTransformer.wovenClass("org/h2/jdbc/JdbcConnection")` 在 self 下为 `null`（从未被织）；`wovenClassCount()==0`。
- `-Dweavergirl.debug=true` 下 self 连一条 `Transformed class: org.h2.jdbc.JdbcConnection` 都不打印（agent 打印）。
→ 说明 **self 引擎的 attach/重织入扫描（`retransformNewlyMatching` / `retransformLoadedClasses`）筛选出了该类，却没有真正把 `byInterface` 的计划交给 `MethodWeaver`**。候选原因：① `SelfWeavePlanner.plansForLoaded()` 内部再走 `appendMatchingMethods` 时遇到 `NAME_PATTERN` 又回到 R1 的死角；② 或 `emitPlans` 的 `loaded == null && fromHeader == false` 分支把它丢弃。

> 这与 `JdbcPluginTest` 的失败是**同一链条**：接口匹配能选到类，但最终没有 METHOD plan。

### 可能的根因（需底座确认）
1. **R1 的放大版**：`SelfWeavePlanner.emitPlans` 在 `NAME_PATTERN` 上没有 plan——无论定义路径还是已加载路径。这才是 `JdbcPluginTest` 与 H2 都失效的**共同根因**；"接口匹配本身"实测是好的（直调 registry 返回命中）。
2. `plansUnchangedFor(clazz)` 对"从未织入"的类是否返回 `true`（应确认它首查 `wovenPlan` 为空时返回 `false`）。
3. `JdbcPluginTest` 用的是 JDK 动态代理：`getInterceptorsForClass` 走 `classIndex`（精确名），`looseDefinitions` 里才处理 INTERFACE；需确认 `classIndex`/`looseDefinitions` 的分桶没有把 INTERFACE 定义漏掉。

### 影响
**demo 靶场的 `/search`、`/search-by-name`、`/svc-b` 全部没有 SQL finding**（实测：13 个端点请求只出 6 条非 SQL 汇）。对 IAST 产品这是"最高频漏洞类型整体不可用"，且两引擎都不行，所以不是"换个引擎绕开"能解决的。

### 期望行为
`JdbcPlugin` 在 H2/MySQL/PG 等驱动上，无论实现类**在 install 前已加载**还是**晚加载**都能触发；`JdbcPluginTest` 在默认引擎下通过。

### 建议落点
1. 根因收敛到 R1：修 R1（定义路径 + 已加载路径的 `NAME_PATTERN` plan）后，先跑 `JdbcPluginTest` 与 H2 探针，是最有效的验证门。
2. 若修 R1 后仍不命中，再查 `plansUnchangedFor` 与 `classIndex`/`looseDefinitions` 对 INTERFACE 的分桶。
3. 加回归测试：`install` 前先 `Class.forName("org.h2.jdbc.JdbcConnection")`，注册 `byInterface("java.sql.Connection") + byNamePattern("prepareStatement")`，之后调用并断言命中。
### 复验（2026-12-10，✅ 修复）
R1 修好之后 R3 随之恢复。底座另加 `weaver-girl-plugins-tests/.../JdbcPluginH2EndToEndTest`。
我的 SQL 汇探针（仅 jdbc+taint 插件）：

```
tainted=true
FINDING sql http.parameter:q
stmt done, findings=1
```
`engine=self` 与 `engine=agent` 各 1 条，一致。demo 随之从 6 条非 SQL finding 恢复为 13 条，
其中 6 条 SQL（`/search`、`/search-by-name`、`/format`、`/split`、`/svc-b`×2）。

---

## R4．`SinkSensor` 对"注册前已加载"的类不织入【高，待确认】

### 现象（待底座确认语义）
产品的 `sensor: true` 规则通过 `context.registerSinkSensor(...)` 注册：对**注册后定义**的类会织入；对**注册前已加载（且可重织）**的类，我目前只能用 `PluginTestHarness.retransform()`（强制重织）才看到注入的 `Taint.sink`。

### 期望行为
与 interceptor 注册一致：`registerSinkSensor` 之后应对"已加载、可重织、且被 `wants()` 选中"的类触发一次重织（或进入 `retransformNewlyMatching` 扫描）。

### 建议落点
`DefaultPluginContext.registerSinkSensor` 在 `publishSinkSensors()` 后触发 `WeaverTransformer.retransformNewlyMatching()`；`installInstructionProbes()` 的 `listenersPresent` 已判断了 sensor 非空，但**没有触发一次扫描**。
### 复验（2026-12-10，✅ 修复）
底座加了 `SinkSensorHooks.revision()`（每次 setSensors/setCallSiteSensors 自增）、
`WeaverTransformer.isStale()` 比较该 revision，`DefaultPluginContext.publishSinkSensors()` 通过
`InterceptorHolder.getRetransformHook()` 触发一次重装 + 重织入；`SinkSensorLateRegistrationTest` 覆盖。
我的探针（sensor 指向 `q.Sink.write`，注册后调用已加载的类）：

```
SENSOR-REGISTERED
STEP touch sink (already loaded by now)
FINDING probe-sensor http.parameter:q
goodbye
```

---

## R5．观测在 `<clinit>`/异常构造上的重入保护【中，待确认】

### 现象
排查 R2 时我一度以为 `SqlExecutionSink.observe` 在异常构造路径上会递归。**简化探针未能复现**（`<clinit>` 里 `String.format` + 抛异常、H2 抛 `JdbcSQLSyntaxErrorException`，在 `taint=true` 下都正常）。先前观察到的 `StackOverflowError` 出现在**一个带非法 SQL 的最简探针**上，推测是探针自身的异常递归而非引擎缺陷。

### 期望
请底座确认 `TaintPropagation.observeSql/observeCommand` 是否有与 `RENDER_DEPTH` 同类的重入闸；若没有，建议加一个（同一线程 `emit` 嵌套时直接返回 `false`），因为 IAST 的探针载荷天然会触发 SQL 语法错误。
### 复验（2026-12-10，✅ 修复）
底座在 `TaintBridge.emitValue` 加了 `DISPATCH_DEPTH`：observer 回调期间再发生的观测直接跳过，
`TaintBridgeDispatchReentrancyTest` 覆盖。重要的是它**没有误吞正常结果**，我专门验证了两个易错场景：
- 同一 scope 内两个不同请求（不同 value/source）：`req1 hits=[sql;]`、`req2 hits=[sql;sql;]`；
- 一个值带两个 source：两条 finding 各自产出（`FINDING sql <- http.parameter:id` 与 `… <- http.parameter:q`）。
- 真实 SQL 语法错误（故意的注入载荷）路径：`FINDING sql` → `CAUGHT JdbcSQLSyntaxErrorException` → `after bad query`，
  两引擎都不再栈溢出。

---

## R6．self 引擎未记录 `getWovenClasses()`【中，代码事实】

### 现象
`WeaverTransformer.wovenClasses` 只在 AgentBuilder 的 `onTransformation` 填充；self 引擎路径下该集合为空。`PluginTestHarness.weave(Class…)` 依赖它判断"是否织入"，于是 self 引擎下走 `weave()` 的测试会误报 "No interceptor matched"（本仓库 `SinkEndToEndTest` 因此改用 `retransform()`）。

### 期望
self 引擎在 `MethodWeaver.weave` 产出新字节时记入 `wovenClasses`（或让 `SelfTransformer.wovenClass(...)` 暴露）；
`WeaverTransformer.getWovenClasses()` 汇总两引擎。
### 复验（2026-12-10，✅ 修复）
`SelfTransformer.wovenClasses()` 暴露本引擎织过的内部名，`WeaverTransformer.getWovenClasses()` 汇总两边。
产品侧随之把 `SinkEndToEndTest` 从绕过断言的 `retransform()` **改回严格的 `weave()`**（它要求类真的带
织入字节），self 引擎下通过。

---

## R7．`StringBuilder.append(char)` 与 `String.charAt` 无数值/字符注册【中，2026-12-10 实测】

> **2026-12-28 版本现状**：本节读数取自底座 release `1.1.0`；产品与 CI 现已钉在 `v1.2.0`
> （`weaver-girl.version=v1.2.0`，靶场脚本 `WEAVER_VERSION=1.2.0`）。下面 `1.1.0` 的复核与结论
> 保留为当时的证据，本轮未在 `1.2.0` 上重跑本表，故不把它当 1.2.0 读数。
>
> **2026-12-10 复核（底座 release `1.1.0`，`5fe2791b`）**：R7 **仍未补**。在 1.1.0 上重跑靶场，
> `verify.sh` 2812/2812、真实 5 漏报/9 误报（99.50%），纯传播断流仍精确落在 `x-sink` 的
> transport #40 `charAtRebuild` / #45 `codePointRebuild` 两条。产品与靶场已对齐到 1.1.0
> （`weaver-girl.version=1.1.0`，靶场脚本 `WEAVER_VERSION=1.1.0`）。
>
> **2026-12-10 R7 已补（底座工作区，`StringCharAtAdvice` + `StringBuilderAppendCharAdvice`）**：
> `String.charAt(int)` 的 advice 把读到的字符经 `TaintPropagation.propagateCharCode` 登记进数值
> 注册表（`Article: char` 的码点即其数值）；`StringBuilder/StringBuffer.append(char)` 的 advice 经
> 新增的 `TaintPropagation.propagateAppendChar` 从同一注册表回标该字符窗口。实测靶场
> `x-sink` transport #40/#45 从 0/6 变 **6/6 命中**，纯传播断流清零。代价（与既有 `hexEncode`/
> `base64Twice`/`unicodeEscape` 同类的**整值变形**精度问题）：`df-doubleEncode`/`df-tripleEncode`
> 的 xss/ssrf 4 条由 NO_REPORT 变 REPORT——字符注册表按**值**登记（`char` 是 primitive），
> 编码器内部拼 `"%253C"` 时用到的 `2`/`5`/`3` 等字符与攻击者 `<b>` 里的同值字符在单请求内
> 合并，这是底座对 primitive 一贯记录在案的取舍。新增单测
> `appendCharStampsTheWindowFromTheCharRegistry` / `appendCharOfACleanValueStaysUntainted`。

### 现象
`String.charAt(i) → StringBuilder.append(char)` 的逐字符重建，污点在 `append(char)` 处断掉。
靶场 `open-iast-taint-bench` 的 `x-sink` 空间里，`sql` 汇（整值判定、与载荷内容无关）在全部
59 个 transport 中**只有 #40 `charAtRebuild` 和 #45 `codePointRebuild` 两条持续断流**，其余 57 条全通；
`x-jdk` 的 `text.codePointToString` 同因整列漏报。这不是内容检查误判，是纯传播断链。

### 根因（已在底座源码定位）
`weaver-girl-core/.../taint/TaintTransformers.java` 在 `StringBuilder` 的 transformer 里织了
`append(String/CharSequence/StringBuffer/Object/char[]/char[]-range/appendCodePoint(int))`，
**唯独没有织 `append(char)`**；`String.charAt(int)` 也没有"字符 → 源"的登记（底座有
`tagNumber`/`lookupNumber` 的数值注册表，但没有等价的字符注册表）。
于是 `charAt` 返回的 `char` 是裸基本类型，`append(char)` 时无 advice 可读其来源，`toString`
后端无法回标。`codePointRebuild` 走 `raw.codePoints().toArray()`→`appendCodePoint(int)`，同一根因：
字符码在 `toArray()` 后作为裸 `int[]` 元素，未随 `appendCodePoint` 回标到 builder。

### 最小复现
```java
String raw = request.getParameter("v");   // 已打 http.parameter:v
StringBuilder sb = new StringBuilder();
for (int i = 0; i < raw.length(); i++) sb.append(raw.charAt(i));
Db.findByConcatenation(sb.toString());     // 期望 REPORT，实测 NO_REPORT
```

### 影响
所有"逐字符处理"惯用式（清洗循环、按字符过滤/转换、`charAt` 重建）在应用层不够粗（不会触发
String 整体的区间传播）时整段丢污点。属真实 IAST 漏报面，中等频率。

### 期望行为 / 建议落点
1. 在 `TaintTransformers` 的 StringBuilder transformer 追加 `.on(named("append").and(takesArguments(char.class)))`，
   advice 里读 `@Advice.Argument(0) char c`，按通道值查字符注册表（与 `appendCodePoint` 同一张表即可），
   命中则把该字符的源写到 builder 的新增窗口。
2. `String.charAt(int)` 织一个 advice：把返回值 `char` 及其源登记进同一张字符/数值通道表
   （复用 `tagNumber` 的值→源思路，按 `char` 值登记）。
3. `codePoints().toArray()` 这条已部分落地（`propagateElementCodes`/`propagateCodePoints`），
   但 `int[]` 元素在 `appendCodePoint` 前已丢标；需保证 `toArray()` 产出的每个 `int` 元素都带上其字符码的源。

> 本仓库不重复实现（底座职责）。补齐后靶场 `x-sink` 的 59 个 transport 应全通、`x-jdk` 的
> `text.codePointToString` 列恢复 REPORT，届时再用 `verify.sh` 复验。

---

## R8．`TaintBridge.capture()` 与并发写 `Scope.marks` 冲突，抛 `ConcurrentModificationException`【中，2026-12-11 实测】

### 现象
靶场 `verify.sh` 全量回放时，`async-pool-execute` 用例**每轮必现**一次 500：
```
java.util.ConcurrentModificationException
    at java.util.IdentityHashMap$IdentityHashMapIterator.nextIndex(IdentityHashMap.java:756)
    at java.util.IdentityHashMap$EntryIterator.next(IdentityHashMap.java:864)
    at com.github.cc11001100.weavergirl.api.taint.TaintBridge.capture(TaintBridge.java:1552)
    at com.github.cc11001100.weavergirl.api.taint.TaintBridge.wrap(TaintBridge.java:1468)
    at java.util.concurrent.ThreadPoolExecutor.execute(ThreadPoolExecutor.java:1340)
    at com.example.taintbench.cases.AsyncCases.lambda$register$1(AsyncCases.java:41)
```
`ThreadPoolExecutor.execute` 的 taint advice 在**提交线程**调 `TaintBridge.wrap(task)` → `capture()`，
后者遍历 `scope.marks.entrySet()`。单个用例连打 240 次不重现、并发压测也不重现，只在
**全量顺序回放**时必现一次——说明与回放序列留下的某段状态有关。

### 根因（代码事实）
`Scope.marks` 是普通 `IdentityHashMap`，没有同步；`Scope` 是 `Scope.marks` 的持有者，会被
`capture()`/`restore()` 的 `SnapshotData` 在跨线程间搬运——`WrappedRunnable.run()` 先
`capture()`（读本线程 scopes）再 `restore(snapshot)`（把快照**重新展开**成新的 `Scope`），
而**提交线程在 `wrap()` 返回后仍在向自己的 `scope.marks` 续写**，worker 侧 `capture()` 又在
遍历同一段生命周期内的表。`capture()` 只保证不修改它遍历的表，不保证别人不同时写。

### 影响
一次 `CME` 会让 `ThreadPoolExecutor.execute` 抛出、应用线程上的业务调用失败——对 IAST 是
**观测副作用**（注入探针不该改变宿主行为），对 RASP 更不可接受。命中概率低但真实。

### 期望行为 / 建议落点
`capture()` 遍历某个 `Scope.marks` 期间，该表不能被结构性修改。最小落地二选一：
1. 给 `Scope.marks` 换 `ConcurrentHashMap`（`IdentityHashMap` 的并发语义不可替代 identity 键，
   需保持 identity —— 可改为包一层同步的 identity 表，或 `capture()` 在 `synchronized(scope)` 下读、写入侧同样加锁）；
2. 或 `capture()` 先 `new IdentityHashMap<>(scope.marks)` 快照一份再迭代（`IdentityHashMap` 自带
   拷贝构造器，一次 O(n) 复制，只在提交任务时发生，不在热路径）。

> 本仓库不重复实现（污点引擎归底座）。修好后靶场 `verify.sh` 应恢复 2812/2812 零 DIFF（当前
> 2811/2812，差的正是这一条）。

---

## 附：本轮已用底座新能力落地的产品侧改造（供确认语义）

| 产品能力 | 使用的底座 API | 状态 |
|---|---|---|
| XSS 汇改为"方法体前置检查" | `PluginContext.registerSinkSensor(SinkSensor)` + `SinkSite`/`Target` | ✅ 落地，demo 6 条回归通过 |
| 汇"命中即阻断"（RASP） | `SinkSite.Target.rejectingOnHit()`、`CallSite(..., blockOnHit)`、`Taint.setBlockThrows` | ✅ 落地，`SensorRegistryEndToEndTest` |
| 净化器告诉引擎"对本汇安全" | `Taint.exemptFromSink(value, source, sinkKind)` | ✅ 落地，`VulnCheckMechanismTest#aSanitiserExemptsItsOutputFromTheMatchingBaseSinks` |
| 请求体源 | `HttpSourceCapture.captureBody(kind, text)` | ✅ 可用（产品 `SourceInterceptor` 的 `label` 直接产出 `http.body:*`） |
| call-site 汇 | `CallSiteSensor` | ⛔ **阻塞于 R2**，规则已支持 `callSite: true`，demo 中注释掉 |
| 跨服务摘要 | `TaintSummaries` | 沿用产品自有 `x-open-iast-taint`（底座摘要同样可用，但产品链路已稳定，未切换） |

> 底座新 API 的**语义设计是对的**：`SinkSite` 的位置模型、`exemptFromSink` 的"按汇豁免"、RASP 的 `rejectingOnHit` 都与 IAST 产品模型严丝合缝。真正卡住产品的是 **R1/R2/R3 三条织入正确性回归**——修好这三条，产品即可完全去掉自写字节码（本次已删除 `SensorTransformer`）。
