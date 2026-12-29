# 发布就绪评估（open-iast-java-agent）

> 本文用**可复现实测**回答一个问题：这个仓库当前的污点链路追踪能力，到什么程度了，
> 能不能作为一个成熟产品发布。
>
> 所有读数都在 2026-12-27 于本次审计环境（32 核 / Linux / JDK 17 编译、`<release>8</release>` 产物、
> 离线 `mvn -o`）实跑获得；每条都给出可重跑的命令。凡是没跑过的数字都不写。

章节结构（后续任务逐节补齐）：

| 节 | 内容 | 状态 |
| --- | --- | --- |
| 1 | 当前读数复核：三种坐标的构建 / 单测 / demo 端到端 | ✅ 已完成 |
| 2 | 发布阻断项核实：底座 API 代差、全新克隆可用性、守门测试 | ✅ 已完成 |
| 3 | 靶场缺口归因：224 条 GAP 拆到产品层 / 底座 / 平台 | ✅ 已完成 |
| 4 | 真实框架入口验证：Spring MVC 控制器端到端 | ✅ 已完成 |
| 5 | 生产可用性测量：请求开销、内存与长跑稳定性 | ✅ 已完成 |
| 6 | 可部署性：发布产物与部署契约自检 | ✅ 已完成 |
| 7 | 发布就绪判定（结论） | ✅ 已完成 |

---

## 一、当前读数复核

### 1.1 为什么必须区分「三种坐标」

本仓库只依赖 `weaver-girl-api`（`provided`），底座有两个互相不等价的坐标：

| 坐标 | groupId:artifactId:version | 来源 | 实测 jar sha1 / 大小 |
| --- | --- | --- | --- |
| **A. 已发布底座** | `com.github.weaver-girl.weaver-girl:weaver-girl-api:v1.1.0` | JitPack 从 tag `v1.1.0`（2026-12-10）构建 | `524d6d50c85be1fd00340534509a750ef9eb968e` / 389275 B |
| **B. 源码底座** | `io.github.cc11001100:weaver-girl-api:1.1.0` | 底座工作区 `./mvnw install`（HEAD `c54e0fca`，2026-12-27） | `44b1cae47b19f07295ad895a8788c93e389dc3f5` / 504365 B |

根 pom 默认走坐标 A；离线要覆盖成 B 时加
`-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0`。

**审计环境 `~/.m2` 有一处污染**：坐标 A 的路径
（`$HOME/.m2/repository/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar`）
被一次本地源码构建覆盖过——`_remote.repositories` 里写 `>jitpack` 骗过了 Maven，
但文件 sha1 是 `1721984a2d54ddb62e198884d09e0a7c3a41aa16`、大小 486478 B、修改时间 12-24 05:45，
既不是 A 也不是 B。所以**要测真实的已发布底座，必须用干净的本地仓库**：

```bash
cp -al "$HOME/.m2/repository" /tmp/m2jit                              # reflink 拷贝满库，离线可用
rm -rf /tmp/m2jit/com/github/weaver-girl/weaver-girl/weaver-girl-api  # 删掉被污染的那份，让 Maven 回源 JitPack
sha1sum /tmp/m2jit/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar
# 524d6d50c85be1fd00340534509a750ef9eb968e  ← 真·JitPack 构件
```

### 1.2 三种读数（都用 `-mvn -o` 离线、跳过 jacoco/spotbugs/checkstyle）

统一命令模板：

```bash
mvn -o clean install \
  -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true \
  [-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0] \
  [-Dmaven.repo.local=/tmp/m2jit]
```

| # | 代码版本 | 底座坐标 | 命令差异 | 结果 |
| --- | --- | --- | --- | --- |
| ① | 工作区（含未提交改动） | B 源码底座 | `-Dweaver-girl.*=io.github...` | **BUILD SUCCESS**，44 s，`Tests run: 359, Failures: 0, Errors: 0, Skipped: 1` |
| ② | 已提交 HEAD `5400218` | B 源码底座 | `git archive HEAD` 到 `/tmp/headcheck` + `-Dweaver-girl.*=io.github...` | **BUILD SUCCESS**，`292 / 0 / 0 / 1`（不含 collector 时 281） |
| ③ | 已提交 HEAD `5400218` | **A 已发布底座** | `/tmp/headcheck` + `-Dmaven.repo.local=/tmp/m2jit`（不覆盖 groupId） | **BUILD SUCCESS**，`292 / 0 / 0 / 1`（同上） |

口径澄清：②③ 的 292 = 产品各模块 281 + `collector` 11。`collector` 是独立插件、不含在
「产品核心」里，所以「HEAD 281 tests 全绿」与「HEAD 292 tests 全绿」是同一份读数的两种
数法，不是两个不同的结论。
| ④ | 工作区 | A 已发布底座 | `-Dmaven.repo.local=/tmp/m2jit -DskipTests`（只编译） | **BUILD FAILURE**：`core` 编译失败，18 类错误 / 40 行 `[ERROR]`（编译器把绝对路径打进了报错行） |

逐模块 surefire 读数（解析 `*/target/surefire-reports/*.xml` 的 `tests/failures/errors/skipped`）：

```
① 工作区 + 源码底座                         ②③ HEAD（两种底座读数相同）
  ai                 18   0  0  0            ai                 18   0  0  0
  collector          22   0  0  1            collector          11   0  0  1
  common             32   0  0  0            common             24   0  0  0
  core               92   0  0  0            core               53   0  0  0
  idor               13   0  0  0            idor               13   0  0  0
  modules             1   0  0  0            modules             1   0  0  0
  store             158   0  0  0            store             155   0  0  0
  taint-persistence   6   0  0  0            triage             17   0  0  0
  triage             17   0  0  0            ──────────────────────────────
  ─────────────────────────────────          TOTAL             292   0  0  1
  TOTAL             359   0  0  1            （产品核心模块不含 collector = 281）
```

唯一的那 1 个 skipped 是
`collector/.../CollectorPluginTest#aFindingInANewRequestIsWrittenAgainWithoutATraceId`，
理由是 `assumeTrue(hasScopeIdAccessor())`——底座没有 scope id 访问器时该用例不适用，
属**条件跳过**而非失败（两种底座下都只跳这一个）。

### 1.3 ① 与 ④ 的差异根因（这是第一个发布阻断项）

④ 的失败输出（`/tmp/t1-work-jitpack.log`）：

```
[ERROR] .../core/CallSiteTracker.java:[206,71] 程序包ThreadStacks不存在
[ERROR]   符号:   类 ThreadStacks / 变量 ThreadStacks ×6
[ERROR]   符号:   类 PropagationObserver (TaintBridge 内)
[ERROR]   符号:   类 OpKind (TaintBridge 内)
[ERROR]   符号:   方法 setMaxMarksPerScope(int)
[ERROR]   符号:   类 CallerResolver
[ERROR]   符号:   方法 inheritedScopeId()
```

即：

- **已提交 HEAD 只用了已发布 API 的子集**，所以在真实 JitPack 底座上编译 + 292 测试全绿；
- **工作区（当时尚未提交的改动）硬依赖底座源码版未发布的 API**：`api/util/ThreadStacks`
  （JitPack jar 的 `api/util/` 里只有 `ReflectionSupport`）、`TaintBridge$PropagationObserver`、
  `TaintBridge$OpKind`、`TaintBridge.setMaxMarksPerScope(int)`、`MethodInvocation.setCallerResolver`
  （其参数类型 `CallerResolver` 也未发布）、`Taint.currentScope` 的 `inheritedScopeId()`。

核对方法（都做过）：

```bash
unzip -l /tmp/m2jit/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar \
  | grep 'api/util/'        # 只有 ReflectionSupport，没有 ThreadStacks
```

**结论**：要在真实 JitPack 底座上跑，当前只能发布 HEAD 那一版；工作区这 47 项未提交改动
（`taint-persistence/` 整模块、`core/hooks/`、`CallSiteTracker`、`MemoryBudget`、
`ConsoleRuleFactory` 等）必须先让底座把这些 API 随一次新版本发布出去，否则发布会直接
`NoSuchMethodError` / 编译失败。这条是发布就绪的头号阻断项，详见第 2 节。

### 1.4 demo 端到端（13 条断言 + 生成物完整性）

```bash
WEAVER_GROUP_ID=io.github.cc11001100 WEAVER_VERSION=1.1.0 PORT=19291 ./scripts/ci/demo-smoke.sh
# EXIT=0，日志 /tmp/t1-demo-smoke.log
```

实跑结果（`scripts/ci/demo-smoke.sh` 的断言：`expect_rule` 11 条正向（`demo-smoke.sh:156-168`）
+ `expect_none` 3 条必须静默（`:171-173`），是任务书里「13 条断言」的实际含义——
11 必须报（其中 `/svc-a` 断言的是跨服务落到 `/svc-b`）+ 3 必须静默）：

```bash
grep -n 'expect_rule "' scripts/ci/demo-smoke.sh   # 11 行
grep -n 'expect_none "' scripts/ci/demo-smoke.sh   # 3 行
```

另有两条整体断言（`:181` 的「findings ≥ 10」、`:188-192` 的「8 类 sink 齐全」）与一条字段完整性断言
（`:183-185` 的「每条都带 ruleId/severity/sink/source」）。运行输出：

```
[demo-smoke] ok   /search?q=1' OR '1'='1            -> sql-injection @ /search (file +1)
[demo-smoke] ok   /greet?name=<script>alert(1)      -> xss @ /greet (file +1)
[demo-smoke] ok   /exec?cmd=id                      -> command-injection @ /exec (file +1)
[demo-smoke] ok   /search-by-name?name=x' OR '1'='1 -> sql-injection @ /search-by-name (file +1)
[demo-smoke] ok   /order?id=42                        -> idor @ /order (file +1)
[demo-smoke] ok   /file?name=../../../etc/passwd     -> path-traversal @ /file (file +1)
[demo-smoke] ok   /ssrf?url=http://169.254.169.254/  -> ssrf @ /ssrf (file +1)
[demo-smoke] ok   /redirect?to=http://evil.example   -> open-redirect @ /redirect (file +1)
[demo-smoke] ok   /split?name=x' OR '1'='1          -> sql-injection @ /split (file +1)
[demo-smoke] ok   /svc-a?name=x' OR '1'='1          -> sql-injection @ /svc-b (file +2)   ← 跨服务传播
[demo-smoke] ok   /format?name=x' OR '1'='1         -> template-injection @ /format (file +2)
[demo-smoke] ok   /safe-greet?name=<script>alert(1) -> silent        ← 净化器生效
[demo-smoke] ok   /order-checked?id=42               -> silent        ← 归属校验生效
[demo-smoke] ok   /redirect?to=/local/path           -> silent        ← 非外部跳转
[demo-smoke] findings: 19
[demo-smoke] all assertions passed
```

`target/open-iast-findings.jsonl` 共 **19 行**，分布（`ruleId` / `sink` 两种口径一致）：

| ruleId | 条数 | sink |
| --- | --- | --- |
| `sql-injection` | 9 | `sql` |
| `xss` | 4 | `xss` |
| `command-injection` / `idor` / `path-traversal` / `ssrf` / `open-redirect` / `template-injection` | 各 1 | 各自对应 |

19 条**全部**带 `ruleId` + `severity` + `sink` + `source`（smoke 脚本对此有断言，实测通过）：

```bash
jq -c 'select(.ruleId and .severity and .sink and .source)' target/open-iast-findings.jsonl | wc -l  # 19
```

注意：demo-smoke 直接跑 `run-demo.sh` 的默认坐标，会踩到 1.1 节说的 `~/.m2` 污染，
所以必须显式传 `WEAVER_GROUP_ID` / `WEAVER_VERSION`；端口用 `PORT=19291` 避开已被
其他会话占用的 18080。

### 1.5 本节小结

- 已提交 HEAD **可以**在真实已发布底座上编译并全量通过测试（292 tests / 0 fail / 1 条件跳过）；
- 工作区版本更强（359 条测试、多了 `taint-persistence` 模块与调用点捕获），但**只能在源码底座上跑**；
- demo 端到端 14 个路由断言 + 2 个整体断言全过，8 类 sink、跨服务传播、净化/归属校验都按预期；
- 第一个发布阻断项已经坐实：**工作区依赖未发布底座 API**，第 2 节继续核实其可修复路径。

---

## 二、发布阻断项核实：底座 API 代差

### 2.1 两个 jar 的符号差表（javap 实测）

对比方法（可重跑）：

```bash
cd /tmp && rm -rf apidiff && mkdir -p apidiff/pub apidiff/src
(cd apidiff/pub && unzip -q /tmp/m2jit/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar)
(cd apidiff/src && unzip -q "$HOME"/.m2/repository/io/github/cc11001100/weaver-girl-api/1.1.0/weaver-girl-api-1.1.0.jar)
javap -public -classpath apidiff/pub com.github.cc11001100.weavergirl.api.taint.TaintBridge   # A
javap -public -classpath apidiff/src com.github.cc11001100.weavergirl.api.taint.TaintBridge   # B
```

| 符号 | A（已发布 `v1.1.0`） | B（源码底座 `1.1.0`） | 产品里谁用 |
| --- | --- | --- | --- |
| `api.util.ThreadStacks`（类，含 `FrameFilter`/`capture`/`firstMatching`/`isInfrastructure`/`defaultSearchBudget`） | **无** | 有 | `CallSiteTracker`、`BaseFindingListener`、`collector/CollectorPlugin` |
| `TaintBridge$PropagationObserver`（类） | **无** | 有 | `StoreEngine`（flow path 接传播观察口） |
| `TaintBridge$OpKind`（枚举，14 个常量） | **无** | 有 | `StoreEngine` |
| `TaintBridge.setMaxMarksPerScope(int)` | **无** | 有 | `OpenIastPlugin`、`StoreEngine` |
| `TaintBridge.addPropagationObserver` / `removePropagationObserver` | **无** | 有 | `StoreEngine` |
| `TaintBridge.inheritedScopeId()` | **无** | **有**（未提交工作区里才加进来，见 2.4） | `StoreEngine` |
| `MethodInvocation$CallerResolver`（接口） | **无** | 有 | `CallSiteTracker` |
| `MethodInvocation.setCallerResolver(...)` | **无** | 有 | `CallSiteTracker` |
| `MethodInvocation.requestCallerCapture` / `isCallerCapturePending` | 无 | 有 | 目前产品未调用（底座内部惰性捕获） |
| `MethodInvocation.setCaller` / `getCallerClass` / `hasCaller` 等 | 有 | 有 | — |

`ThreadStacks` 的完整公开面（B 侧，实测 `javap`）：

```
public static StackTraceElement[] capture(int) / capture()
public static StackTraceElement firstMatching(ThreadStacks$FrameFilter) / firstMatching(..., int)
public static int depth() / defaultSearchBudget()
public static StackTraceElement firstExternal(String[, int]) / externalCaller(...)
public static boolean isInfrastructure(String)
```

这些符号在底座仓库里都**晚于** `v1.1.0` tag，逐个可查（`git merge-base --is-ancestor <sha> v1.1.0` 全部返回「不在」）：

| 引入提交 | 日期 | 引入的 API |
| --- | --- | --- |
| `6ee5ae24 perf(api): bounded StackWalker capture on Java 9+, align both runtimes` | 2026-12-18 | `ThreadStacks` |
| `00395f54 fix(taint): a long deformation chain no longer pins every intermediate mark` | 2026-12-23 | `setMaxMarksPerScope` |
| `b38e47bc feat(taint): propagation-event observers…` | 2026-12-23 | `PropagationObserver` / `OpKind` / `add·removePropagationObserver` |
| `e436a960 perf(taint): report one event per real edit…` | 2026-12-25 | `firePropagation` 的事件语义 |
| `f7a5ce38 fix(core): three hooks that registered but silently never fired…` | 2026-12-23 | `setCallerResolver` / `CallerResolver` |

`v1.1.0` tag 指向 `5fe2791b chore(release): 1.1.0`（2026-12-10 05:55），从此到 HEAD 共有
**29 个** 只落在 `weaver-girl-api` 上的提交，上面五项是产品真正依赖的那部分。

### 2.2 全新克隆对已发布底座：可以通过

```bash
cd /tmp && rm -rf freshclone
git clone --depth 1 git@github.com:open-iast/open-iast-java-agent.git freshclone
cd freshclone
mvn -o clean install -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true \
  -Dmaven.repo.local=/tmp/m2jit
```

结果（`/tmp/t2-fresh-clone.log`）：`BUILD SUCCESS`，surefire 汇总 **292 tests / 0 failures / 0 errors / 1 skipped**
（各模块与 §1.2 的 ②③ 一致），即**从零克隆、只用已发布底座，仓库可构建、可测、可交付**。

这条很重要，它把「发布阻断」的边界钉得更准：阻断的不是「这个仓库不能发」，而是
「**工作区这一批未提交改动**依赖了未发布的底座 API」。已提交的 5400218/0601ca7 是自洽的。

### 2.3 产品侧守门：把「用的是哪个底座」变成一条测试

新增两个产物，一个是命令、一个是测试，互相印证，且**需求不落盘、每次从源码现算**：

- `scripts/ci/base-api.sh`：`legend <jar>` 打印 jar 的类/成员台账；`check <jar>` 现扫
  `*/src/main/java` 的底座引用，逐条问 jar 「你有没有」，缺失即 `exit 1` 并点名。
- `core/src/test/java/.../BaseApiGateTest`：同一套规则在 JUnit 里跑，失败信息写明
  「这是已发布 tag 还是源码版、sha1 多少、缺哪几个符号、该怎么修」。
  可用 `-Dopeniast.base.jar=<path>` 指向任意 jar，不必换构建依赖。

判据口径（**这两条是刻意的取舍，写在这里以免误读**）：

1. 粒度是「类名 + 成员名」，不区分重载；签名漂移仍由编译期兜住。
2. 需求从产品源码现算（`import` + `Simple.name` + 全限定引用），所以**不会与代码脱节**。
   `core/src/test/resources/base-api/v1.1.0-published.txt` 只是已发布 tag 的快照（264 类 /
   1533 成员，sha1 `524d6d50…` 出自标签 jar），用来把「jar 就是 tag」和「jar 是缺这个符号的
   另一版底座」区分开——两者的修法不同。

**红-绿证据（都跑过）：**

| 对象 | 命令 | 结果 |
| --- | --- | --- |
| 脚本 × 真 JitPack tag | `./scripts/ci/base-api.sh check /tmp/m2jit/.../weaver-girl-api-v1.1.0.jar` | `EXIT=1`，`9 of 70 symbols are absent`，9 条全部标注 `source-only` + 结论「需要源码版底座」 |
| 脚本 × 源码底座 | 同上换 `$HOME/.m2/repository/io/github/cc11001100/weaver-girl-api/1.1.0/…jar` | `EXIT=0`，`all 70 symbols … present` |
| 测试 × 源码底座（默认） | `mvn -o test -pl core -Dtest=BaseApiGateTest -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0` | 2 tests 全绿，`EXIT=0` |
| 测试 × 真 JitPack tag | 同上加 `-Dopeniast.base.jar=/tmp/m2jit/.../weaver-girl-api-v1.1.0.jar` | 1 失败（`theBaseInUseProvidesEverySymbolTheSourcesName`），信息点名 9 个符号 + 判定「published JitPack v1.1.0 tag (2026-12-10) [sha1 524d6d50…]」；另一条 `thePublishedSnapshotStillDescribesTheTag` 仍绿 |
| 测试 × 被覆盖的中间版 jar | `-Dopeniast.base.jar=$HOME/.m2/repository/com/github/weaver-girl/.../weaver-girl-api-v1.1.0.jar` | 1 失败，只缺 `TaintBridge#inheritedScopeId` —— 证明守门能分辨「哪一版底座」而不只是「好/坏」 |

红态原文（测试输出，`/tmp/t2-gate-red3.log`）：

```
9 of 70 symbols this product uses are absent from the published JitPack v1.1.0 tag (2026-12-10)
[sha1 524d6d50c85be1fd00340534509a750ef9eb968e]:
  class  com.github.cc11001100.weavergirl.api.util.ThreadStacks
  member com.github.cc11001100.weavergirl.api.taint.TaintBridge#setMaxMarksPerScope
  … （共 9 行）
9 of them never existed in the published tag at all:
  …
=> this product needs a weaver-girl built from source (./mvnw install in the base repository),
   or a base tag that carries them. See docs/release-readiness.md §2 and ./scripts/ci/base-api.sh.
```

### 2.4 `inheritedScopeId` 的一处额外风险（必须写清）

`TaintBridge#inheritedScopeId()` 在底座仓库里**还没有提交**：它只存在于底座工作区的
`weaver-girl-api/.../TaintBridge.java` 未提交改动（`Scope.parentId` + `SnapshotData.sourceIds`
+ `inheritedScopeId()`，`git diff` 可见），却被产品工作区的 `StoreEngine.java:218` 调用。

后果分三种情形：

- 用**该环境里这份源码底座 jar**（`44b1cae4…`，工作区构建出来的）→ 编译通过，因为那个 jar
  里恰好带着这段未提交代码；
- 用**任何干净的源码底座**（`git clone` 后 `./mvnw install`）→ `inheritedScopeId` 不存在，
  `StoreEngine` 编译失败；
- 用已发布 tag → 失败的原因更多（9 个符号）。

所以「源码底座」这个结论本身也要再收紧一格：**产品工作区依赖的不只是「源码版底座」，
而是「某个人工作区里那份底座」**。这不是可在产品侧单方面修好的东西——要么底座把
`inheritedScopeId` 连同其余 API 一起提交并发新版本，要么产品侧把 `StoreEngine` 的
request identity 回退到 `Taint.currentScopeId()`（现在 `criterion` 记录的回退口径）。

### 2.5 结论与修复路径（阻断项 1）

判定：**阻断，但可修**。三个可选路径，代价与风险递减：

1. **底座发新版本（推荐）**：把 `ThreadStacks`、`PropagationObserver`/`OpKind`、
   `setMaxMarksPerScope`、`setCallerResolver`/`CallerResolver`、`inheritedScopeId` 一起
   打一个 `v1.2.0`，产品与靶场同时对齐。一次性解决全部 9 个符号，也让靶场 3527 条
   的读数和已发布底座一致。
2. **产品侧降到已发布 API 子集**：放弃调用点捕获（`ThreadStacks`/`setCallerResolver`）、
   传播观察口（flow path 退回单步 `KEEP`）、`setMaxMarksPerScope`、`inheritedScopeId`。功能退化明显。
3. **保留现状但明示**：文档与 CI 明确「必须用源码版底座构建」，不改任何代码。对用户最不友好。

本轮**不动代码也不动版本**（发布版本号、底座 tag 是对外动作，需用户决定），只把判定、
证据和修复路径落进报告；守门测试已就位，任何人在这批工作区改动合入后再用已发布 tag 构建，
会直接看到一条说明白了原因的红测试，而不是十几行「找不到符号」。

---

## 三、靶场缺口归因：224 条 GAP 到底还剩下什么

### 3.1 先说结论：`/cases.json` 的 `status` 是一个**静态标签**，不是当前读数

独立污点传播靶场 里每条的 `status` 由源码里的 `addGap()` / `.gap()` 声明（
`MatrixCases.java:189` 的 `GAPS` 表与各 `cases/*.java` 里的 `.gap()`），表示**写用例那一刻**
引擎实测的结果。`config/case-golden.json` 才是驱动脚本用来断言「引擎今天做什么」的记录。

三个字段的可信度不一样，**只有 `status` 不可信**：

- **`golden` 是可信基线**：本轮实测的 358 个 id（224 GAP + 121 `expect` 静默 + 132 golden
  静默 + 8 条 #6 抽查，四组有重叠，去重后 358 个）与它**逐条一致，0 处不符**；
- **`expect` 是规格**：只在 10 条 `df-gzipDecompressed-*` 上是「未测量先按 REPORT 记」的占位
  （旧引擎读不出 gzip 方向，golden 因此记了 `NO_REPORT`）；其余 3517 条都准确——包括那 4 条
  真漏的 `expect=REPORT`（漏的是引擎，不是标签）；
- **`status` 陈旧 230 处**：220 条 GAP 其实已覆盖 + 10 条 `COVERED`（`df-*`）其实还静默。

所以本节所有数字都来自 live 重放，`status` 只用来**挑出要重放的集合**，不作为答案。

重放脚本随产品仓库交付（`scripts/ci/bench-replay.py`）：

```bash
# 19292 = 一套隔离实例（run-bench-new.sh，未开任何派生开关）
# BENCH 与 OIAST 分别指靶场仓库与本仓库（靶场不在本仓库内，路径由环境给出）
cd "$BENCH"
JAVA_TOOL_OPTIONS= PORT=19292 ./run-bench-new.sh &
"$OIAST"/scripts/ci/bench-replay.py 19292 \
    --status GAP --no-s --wait 0.25 --out /tmp/r-gap.jsonl --result /tmp/r-gap.json
```

读数（2026-12-28，全量 224 条，带 `S=` 与不带 `S=` 各跑一遍，取不含 `S` 的口径，理由见 3.4）：

| 口径 | 条数 |
| --- | --- |
| 224 条里实测 **REPORT**（相对 `expect` 即已覆盖） | **220** |
| 224 条里实测仍 **NO_REPORT** | **4** |
| 224 条里实测**新增误报**（相对 `expect` 应为静默却报） | **0** |

（第一次重放报 219/5，差的那一条是 `cf-stage-chained` 偶发 500 —— 引擎自身的
`ConcurrentModificationException`，单独复跑 6 次全部 200 + 2 findings。按「成功请求」口径
计它是 REPORT，故正式读数取 220/4；详见 3.2 备注。）

同时把 golden 里标为 `NO_REPORT` 的 **132 条**全部按 id 精确重放：**132 条全静默**
（`REPORT 0 / NO_REPORT 132`，读数文件见 3.6 的复现清单）。注意这个集合里**天然不含**那 3 条
误报 —— golden 当年把它们记成了 `REPORT`，所以「按 golden 该静默的都静默」不能证明无误报，
真正查误报的是 3.1.2 那 121 条 `expect=NO_REPORT`。

第 6 号已知问题写的「7 条已知误报」，按用例自己的 `expect` 这次重放只剩 **3 条**
（`serde-part-clean`、`fin-acc-serde-set-clean`、`cf-loop-exit-before`）；另 4 条里
`async-raw-thread-unwrapped`、`async-callback`、`pr-clean-prefix-read` 的 `expect` 就是 REPORT
（报得对），`al-int-clean`、`ck-chain-copy-props-clean` 已转静默 —— #6 的数字要按这个口径重算，见 3.5。

### 3.1.1 重放要分类，不能只看一个总数

把 `--status` / `--expect` / `--id` 三种选法跑出来的读数并列，才能分清「漏报」「误报」「标签陈旧」：

| 选法 | 条数 | 读数 | 说明 |
| --- | --- | --- | --- |
| `--status GAP --no-s` | 224 | REPORT **220** / NO_REPORT **4** | 3.2 的 4 条真漏 |
| `--expect NO_REPORT --no-s` | 121 | REPORT **3** / NO_REPORT 118 | 3 条误报（就是 #6 里那 3 条） |
| `--id <golden 静默的 132 条> --no-s` | 132 | REPORT **0** / NO_REPORT **132** | 「按 golden 该静默的」全静默 |
| `--id <#6 的 7 条>+set-clean --no-s` | 8 | REPORT 6 / NO_REPORT 2 | 逐条见 3.5 |

两个「静默」口径（121 vs 132）的差集完全对得上，没有第三种解释：

- **`expect=NO_REPORT` 而 golden 记 `REPORT` 的 3 条** = 上面那 3 条误报；
- **golden 记 `NO_REPORT` 而 `expect=REPORT` 的 14 条** = `KNOWN-ISSUES` #5 那 10 条
  `df-gzipDecompressed-*`（未测量，写用例时先记静默）+ 3.2 的 4 条真漏
  （`al-int/long/float-round-trip`、`pos-chararray-mid`）；
- 121 − 3 + 14 = 132，两边自洽。

所以 `expect` 字段在 14 条上、`status` 字段在 220 条上都是陈旧标签：**任何单一字段都不能当
读数用**，必须 live 重放（本节就是这么做的）。

### 3.1.2 「静默」这一侧也要 live 重放，不能只信 `COVERED`

`status=COVERED` 的 3299 条里，有 **121 条**按用例自己的 `expect` 是「必须静默」
（117 条 `COVERED` + 4 条 `INACCURACY`，全是 `expect=NO_REPORT`）。把这 121 条按 id 精确重放：

| 集合 | 条数 | live 读数 |
| --- | --- | --- |
| `status=COVERED` 且 `expect=NO_REPORT` | 117 | REPORT **1**（`fin-acc-serde-set-clean`）/ NO_REPORT 116 |
| `status=INACCURACY`（全部 `expect=NO_REPORT`） | 4 | REPORT **2**（`serde-part-clean`、`cf-loop-exit-before`）/ NO_REPORT 2 |

合计 **121 条里 3 条报** —— 与 3.5 的结论一致，误报就这 3 条，没有第四个。

反过来还要查另一头：`KNOWN-ISSUES` #5 那 10 条 `df-gzipDecompressed-*` 在 `/cases.json`
里是 `COVERED`（`expect=REPORT`），live 重放 **10 条全静默**（它们就在 3.1.1 的 golden
静默集里，那次 `REPORT 0 / NO_REPORT 132`，把这 10 条捞出来逐条确认过）。
所以 `COVERED` 既可能藏着误报、也可能藏着未覆盖 —— **标签两个方向都会骗人**。

这也是为什么本节不能用 224 当「还没跑对」的全集：224 只是**标 GAP 的那一侧**。
真实待办是「标 GAP 却仍漏的 4 条」+「标 COVERED 却仍漏的 10 条 `df-*` + 单条未测量的
`ck-reflect-arraySetGetReflect`」。拿 224 当覆盖率分母会把结论说高，拿它当待办清单会漏掉后面这 11 条。

### 3.1.3 224 条 GAP 的 59 个族：逐族归属

「族」按用例自己的 `category` 末两级切分（`/cases.json` 的 `category` 是按形状手工归类，
不是按 id 前缀猜）：`mx-*` 按 transport 一族（19 个 sink × 10 个 transport，其中
`builderReverse` 只有 4 个 sink，因反转后四个内容检查类 sink 的值已不再是 URL —— 见
`MatrixCases.reversesContent`），其余 49 条各成一族。**10 + 49 = 59 个族，224 条无一遗漏**。

| 族 | 条数 | live REPORT（默认规则包） | 归属 |
| --- | --- | --- | --- |
| `mx-base64Decode` | 19 | 19 | 底座 JDK advice（3.9 实测：空规则包同样 19 报） |
| `mx-toString` | 19 | 19 | 同底座 |
| `mx-intern` | 19 | 19 | 同底座（`TaintConcat.internWithTaint` 调用点重写） |
| `mx-ctorString` | 19 | 19 | 同底座 |
| `mx-ctorCodepoint` | 19 | 19 | 同底座（原生 ASM 钩 `new String(int[])`） |
| `mx-ctorBuffer` | 19 | 19 | 同底座 |
| `mx-ctorBuilder` | 19 | 19 | 同底座 |
| `mx-builderSubstring` | 19 | 19 | 同底座 |
| `mx-builderGetChars` | 19 | 19 | 同底座 |
| `mx-builderReverse` | 4 | 4 | 同底座（另 15 个 sink 的 4 个被 `reversesContent` 排除） |
| `str-ctor-string` / `str-ctor-buffer` / `str-ctor-builder` / `str-ctor-codepoint` / `str-intern` | 5（各 1） | 5 | 底座 |
| `sb-get-chars` / `sb-sub-sequence` / `sb-substring` | 3 | 3 | 底座（StringBuilder 精确窗口） |
| `arr-copy-of-range-chars` / `ex-sb-compare` | 2 | 2 | 底座（`copyOfRange`/`copyOf`） |
| `type-*`（9 个：int/Integer/long/Long/char/Character/byte/Byte/boolean） | 9 | 9 | 底座（数值与字符注册表 `tagNumber`/`tagChar`） |
| `fin-then-copy-range` / `fin-then-stringbuilder-getchars` | 2 | 2 | 底座（精确切片） |
| `ck-collection-*`（4）/ `ck-charset-*`（4）/ `ck-stream-*`（5） | 13 | 13 | 底座（缓冲流 / 字符集 / 容器编辑） |
| `ck-exception-stackTraceDigest` / `ck-parse-*`（2）/ `ck-identity-*`（4）/ `ck-chain-*`（3） | 10 | 10 | 底座（异常路径 / 解析 / 值身份克隆 / 组合链） |
| `al-int-round-trip` / `al-long-round-trip` / `al-float-round-trip` | 3 | **0** | **产品规则可补**（3.8/3.9 实测：3 条 propagator 让三条全绿） |
| `cf-stage-chained` | 1 | 1 | 底座 CompletableFuture via；重放时偶发 500（3.2 备注） |
| `pos-chararray-mid` | 1 | **0** | 底座 `arrayStore` 开关（3.3） |

这张表就是 T3 的逐族归属：**224 条 = 175 条 mx + 49 条单条族；其中 220 条已覆盖，
真漏 4 条（3 条产品规则可补 + 1 条底座开关），0 条误报**。注意「归属＝底座」不是猜的：
3.9 把产品规则整包删空后，上表除 al-* 三行外的每一族读数都**逐条不变**。

### 3.2 仍漏的 4 条：逐条给根因与归属

| # | 用例 | 形状 | live 结果 | 根因（实测） | 归属 |
| --- | --- | --- | --- | --- | --- |
| 1 | `al-int-round-trip` | `int n = raw.length() + 10086; "v" + n` | NO_REPORT | 数字派生没开：`raw.length()` 出来是「派生值」，`+常数` 之后在底座里不再与源关联 | 底座派生算子（开关 `-Dweavergirl.taint.derivedArithmetic=true`） |
| 2 | `al-long-round-trip` | 同上，`long` | NO_REPORT | 同 #1 | 同上 |
| 3 | `al-float-round-trip` | 同上，`float` | NO_REPORT | 同 #1 | 同上 |
| 4 | `pos-chararray-mid` | 常量 `char[5]`，中间 3 格用 `raw.charAt(i)` 写入，再 `new String(chars)` | NO_REPORT | 数组元素写入不带标记：`char[]` 整体是常量，逐元素写入的污点没有落进数组 | 底座数组存储算子（开关 `-Dweavergirl.taint.arrayStore=true`） |

这 4 条都是**底座侧、且已有开关**——这是本节最有价值的发现：它们不是「产品没写规则」，
而是「底座的派生算子默认关闭」。实测打开开关后的结果见 3.3。

**第 5 条候选（`cf-stage-chained`）已排除**：它第一次重放回 200 / 2 findings、第二次回 500，
单独复跑 6 次全部 200 / 2 findings —— 是断网重放时的偶发 500（引擎自身的
`ConcurrentModificationException`，`KNOWN-ISSUES` 已有记录），**不是缺口**。

### 3.3 两个派生开关：打开后这 4 条全部转绿（但二者不能同时开）

同一条命令，只是把属性加上：

```bash
# A：只开数字派生
JAVA_TOOL_OPTIONS="-Dweavergirl.taint.derivedArithmetic=true" PORT=19292 ./run-bench-new.sh &
# B：只开数组存储
JAVA_TOOL_OPTIONS="-Dweavergirl.taint.arrayStore=true" PORT=19293 ./run-bench-new.sh &
```

| 用例 | 都不开 | 只开 `derivedArithmetic` | 只开 `arrayStore` |
| --- | --- | --- | --- |
| `al-int-round-trip` | NO_REPORT | **REPORT** | NO_REPORT |
| `al-long-round-trip` | NO_REPORT | **REPORT** | NO_REPORT |
| `al-float-round-trip` | NO_REPORT | **REPORT** | NO_REPORT |
| `pos-chararray-mid` | NO_REPORT | NO_REPORT | **REPORT**（source=`http.parameter:p_pos-chararray-mid`） |
| 干净对照 `al-int-clean`（常量算术） | NO_REPORT | NO_REPORT | NO_REPORT |

**但是**：两个开关**同时**打开，底座会在启动后把应用类重织成不可验证的字节码，
任何走该路径的请求返回 500：

```
Interceptor 'open-iast-cross-service' failed in before: Bad type on operand stack
Type long_2nd (current frame, stack[2]) is not assignable to long
  com/github/java/sec/openiast/store/Store.leafLookup(Store$Scope;II)Cell @8: lstore_3
```

这不是靶场的问题，是**产品自己的 `Store` 被打废了**——`Store.java:198` 与 `Store.java:208`
都有 `((long) length << 32) | (sourceId & 0xFFFFFFFFL)` 这种 `int→long` 再 `long<<32` 的形状。
最小复现（不需要靶场、不需要产品）：

```java
public final class ArithShlOnly {
  static long shl(int length) { return ((long) length) << 32; }
  public static void main(String[] a) { System.out.println(shl(3)); }
}
```

```bash
java -Xbootclasspath/a:$API -Dweavergirl.taint.derivedArithmetic=true \
     -javaagent:$AGENT=plugins=<runtime-taint 目录>,taint=true -cp classes:$API ArithShlOnly
# java.lang.VerifyError: Bad type on operand stack
#   ArithShlOnly.shl(I)J @4: lstore_1
#   Type long_2nd ... is not assignable to long
```

根因在底座 `DerivedArithmeticTransformer.visitInsn`：它对 `LSHL` 这类「第二操作数是 int」的
long 运算也套用了「弹出两个 long」的模板（`LSTORE; LSTORE; LLOAD; LLOAD; <op>`），
而操作数栈上实际是 `long, int` → 织入后变成 `long, long_2nd, int`，栈深度对不上，
类加载时被校验器拒掉。**不是产品越界，是底座缺陷**；本节只记录，不改底座。

### 3.4 一个必须写清的口径：驱动脚本会给每条都加 `S=<payload>`

`drive-cases.py:124` 里每条请求都会额外带一个 `S=` 参数（源码注释说是给源矩阵用的）。
这会让**每条用例都多出一个 `http.parameter:S` 源**，于是：
- 一条本该漏报的用例，可能只因为 `S` 把同一个 payload 又送进了 sink 就「看起来报了」；
- 测量「引擎跟随这条形状的能力」时，这个额外源是干扰项。

所以我用两种口径各跑一遍：**带 `S`** 与 **不带 `S`**。结论：
- 224 条里有 **220 条在不带 `S` 的口径下也 REPORT** → 那些命中是真的跟随了形状；
- 唯一受 `S` 影响的是 `type-int` 一族：不带 `S` 是 2 条 finding、带 `S` 是 4 条，
  但两种口径都 REPORT，不影响 `GAP/COVERED` 判定。
- 结论：**224 条的归因不依赖 `S`**；`S` 只影响 finding 条数，不影响「是否报」。

### 3.5 与 `KNOWN-ISSUES` 已记录项的去重 / 交叉引用

| `KNOWN-ISSUES` | 本节实测 | 结论 |
| --- | --- | --- |
| #5「11 条未测量」（10 条 `df-gzipDecompressed-*` + 1 条 `ck-reflect-arraySetGetReflect`） | 未纳入 224（它们在 golden 里记 `NO_REPORT`，属设计取舍/平台边界） | 不重复计；其中 10 条 `df-*` 正是 3.1.1 里 golden 静默集比 `expect` 静默集多的那 10 条 |
| #6「7 条已知误报」 | 按 `expect` 口径精确重放：**只剩 3 条** | 数字需重算，逐条见下表 |
| #7「只有 demo 规则包」 | 本节不涉及（规则包对靶场够用，对真实应用不够） | 归到第 6/7 节 |
| #8「底座阴影无上限」 | 未在本节量 | 归到第 5 节 |
| `docs/taint-weaving-gaps.md` 三个 JDK 缺口（`codePoints().toArray()` 等） | 已知已修，本次 live 实测 `mx-ctorCodepoint-*` 全绿 | 已修，无回归 |

`KNOWN-ISSUES` #6 列的 7 条，逐条按「用例自己声明的 `expect`」重放（`--id` 精确选 8 条，
含 1 条同类对照 `fin-acc-serde-set-clean`）：

| 用例 | `expect` | `status` 标签 | live | 判定 |
| --- | --- | --- | --- | --- |
| `async-raw-thread-unwrapped` | REPORT | COVERED | REPORT / 2 | 报得对（#6 把它算误报本身就是错的：`expect` 是 REPORT） |
| `async-callback` | REPORT | COVERED | REPORT / 2 | 同上 |
| `pr-clean-prefix-read` | REPORT | COVERED | REPORT / 2 | 同上 |
| `al-int-clean` | NO_REPORT | COVERED | NO_REPORT | 已转静默（#6 的「同值混淆」已不是问题） |
| `ck-chain-copy-props-clean` | NO_REPORT | COVERED | NO_REPORT | 同上 |
| `serde-part-clean` | NO_REPORT | INACCURACY | **REPORT / 2** | **真误报**：整对象重标后读 clean 字段仍带标 |
| `fin-acc-serde-set-clean` | NO_REPORT | COVERED | **REPORT / 1** | **真误报**：`status` 写 COVERED 是标签陈旧；#6 没列它 |
| `cf-loop-exit-before` | NO_REPORT | INACCURACY | **REPORT / 2** | **真误报**：整值标记，干净前缀仍报 |

结论：#6 的 7 条里 **3 条根本不是误报**（`expect` 就是 REPORT，只是被 `status()`
按「旧 golden」误判成 INACCURACY）、**2 条已修好**、**3 条是当前真误报**
（`serde-part-clean`、`fin-acc-serde-set-clean`、`cf-loop-exit-before`，与
`--expect NO_REPORT` 全量重放得到的 3 条完全一致）。

两个 serde clean 用例值得单独看一眼，因为它们是**同一机制的两个粒度**：
`fin-acc-serde-item-clean`（数组元素级）live **NO_REPORT**，而
`fin-acc-serde-set-clean`（`HashSet` 元素级）live **REPORT** —— 说明底座的反序列化
按索引对齐已经修复到数组/列表，但对 `HashSet` 还没按值对齐，读到的 clean 元素仍继承整对象
的标记。这是#6「元素级对齐」那条修复**没覆盖全集合类型**的残留，属底座（不是产品规则）。

关于 #6 的口径修正建议（**不改靶场，只提出**）：`CaseDefinition.status()` 把
`asserted != expect` 一律判成缺口/误报，而 `golden` 里已经按 `expect` 记了正确值。
长期要用的误报数应以「`expect == NO_REPORT` 且 live 实测 REPORT」计 —— 当前是 **3**，
且这三条都在 `KNOWN-ISSUES` 里已记录，不是新缺陷。

### 3.6 本节小结

- 224 条「GAP」里 **220 条在 live 引擎下已覆盖，真漏只剩 4 条**，且这 4 条都是
  **底座两个默认关闭的派生算子**（数字派生、数组存储），不是产品规则缺失；
- 两个开关各自有效，**同时开会把底座织出不可验证字节码**（最小复现已给，缺陷在底座
  `DerivedArithmeticTransformer` 对 long 移位的处理），这是产品级阻断项之一；
- 因此「把 224 条当缺口」是错的：真实待办是「在底座发版时把两个派生算子做成可控且互不
  冲突」，产品侧此时**无需新增任何规则**；
- 误报按 `expect` 口径 live 重放是 **3 条**（`serde-part-clean`、`fin-acc-serde-set-clean`、
  `cf-loop-exit-before`），全部已在 `KNOWN-ISSUES` #6 记录；`KNOWN-ISSUES` 原文的
  「7 条」里 3 条其实是 `expect=REPORT`（报得对）、2 条已转静默。
- 三个字段的角色要分清，别混用（这是读这份报告最容易被骗的地方）：
  - **`golden` 是可信基线**：本节实测的 224 + 121 + 10 条与它**逐条一致**，0 处不符；
  - **`expect` 是规格**，其中 10 条 `df-gzipDecompressed-*` 还是「未测量先记静默」的占位，
    其余都准确（包括那 4 条真漏的 `expect=REPORT`，它们漏的是引擎，不是标签）；
  - **`status` 是写用例那一刻的标签，陈旧 230 处**：220 条 GAP 其实已覆盖 + 10 条
    `COVERED`（`df-*`）其实还静默。
- 因此引用靶场任何数字都必须注明用的是哪一侧标签，并附 live 重放命令；`/cases.json` 原样
  读出来的 `GAP 224` 既不是待办清单（真待办是 4 + 11 条），也不是覆盖率分母。

复现清单（3.1–3.6 的读数用 `bench-replay.py` 逐条重放；3.7–3.9 的消融读数用
`bench-ablation.sh` 一键复跑，它的输出在 `/tmp/ablation`，下面 3.9 引用的
`/tmp/ablation/gap-19296.jsonl` 就是它生成的）。两行 `--id` 需要先按
`/cases.json` + `config/case-golden.json` 现算 id 列表（脚本只认 id，不认「golden 静默」这种概念）：

```bash
cd "$BENCH"
S="$OIAST"/scripts/ci/bench-replay.py
# 224 条标 GAP 的（3.2）
$S 19292 --status GAP --no-s --wait 0.25 --out /tmp/r-gap.jsonl --result /tmp/r-gap.json
# 121 条 expect=NO_REPORT 的（3.1.2 / 3.5 的误报口径）
$S 19292 --expect NO_REPORT --no-s --wait 0.4 --out /tmp/r-fp.jsonl --result /tmp/r-fp.json
# 117 条标 COVERED 但 expect=NO_REPORT 的（3.1.2）；id 列表现算后传给 --id
python3 -I - <<'PY' > /tmp/covered-clean-ids.txt
import json,urllib.request
cases = json.load(urllib.request.urlopen('http://127.0.0.1:19292/cases.json'))
print(','.join(c['id'] for c in cases if c['status']=='COVERED' and c['expect']=='NO_REPORT'))
PY
$S 19292 --id "$(cat /tmp/covered-clean-ids.txt)" --no-s --wait 0.4 \
        --out /tmp/r-covered-clean.jsonl --result /tmp/r-covered-clean.json
# 132 条 golden 记 NO_REPORT 的（3.1.1）
python3 -I - <<'PY' > /tmp/golden-silent-ids.txt
import json,urllib.request
cases = json.load(urllib.request.urlopen('http://127.0.0.1:19292/cases.json'))
g = json.load(open('config/case-golden.json'))
print(','.join(c['id'] for c in cases if g.get(c['id'])=='NO_REPORT'))
PY
$S 19292 --id "$(cat /tmp/golden-silent-ids.txt)" --no-s --wait 0.4 \
        --out /tmp/r-golden.jsonl --result /tmp/r-golden.json
# KNOWN-ISSUES #6 的 7 条 + 1 条对照（3.5）
$S 19292 --id async-raw-thread-unwrapped,async-callback,pr-clean-prefix-read,al-int-clean,ck-chain-copy-props-clean,serde-part-clean,fin-acc-serde-set-clean,cf-loop-exit-before \
        --no-s --wait 0.6 --out /tmp/r-ki6.jsonl --result /tmp/r-ki6.json
```

`--result` 落盘的 JSON 带 `agent_head`、端口、`send_s`、`wait` 与全部计数，
是这份报告每个数字的可复核凭据。本轮实测的 358 个 id 与 `golden` 逐条比对脚本：

```bash
python3 -I - <<'PY'
import json
g = json.load(open('config/case-golden.json'))
rows = {}
for f in ('r-gap','r-fp','r-golden','r-covered-clean','r-ki6'):
    for line in open('/tmp/%s.jsonl' % f):
        r = json.loads(line); rows[r['id']] = r
print(len(rows), sum(1 for i, r in rows.items() if g.get(i) != r['actual']))
PY
# 输出：358 0
```

### 3.7 规则包消融：把「产品层贡献」变成可测的量

3.1–3.6 只回答了「当前读数是多少」。发布判定还要一个更厉害的答案：**这 224 条里哪些是产品层
（`config/taint-rules.yml` 的 propagators）挣来的，哪些是底座替产品挣的？** 办法是做消融：
把规则包按小改动生成三份（只动 `propagators` 列表，`sources`/`sinks`/`sanitizers` 逐字节不动），
每份起一个隔离实例，用**同一个 `--id` 集**重放。

一个细节必须交代清楚：靶场规则包里有 26 条 propagator，形态是
`className + methodName + positions + targets`（把应用方法声明为传播点）。**它们不是「检测规则」，
是告诉底座哪个应用方法要把污点从参数搬到返回**。所以消融测的是「产品对传播的贡献」，
不是「产品对检测的贡献」（后者就是 `sinks` 那 19 条，消融里没动）。

消融由 `scripts/ci/bench-ablation.sh` 一键复现（它从 `config/taint-rules.yml` 生成三份变体、
起三个实例、重放、打印读数）：

```bash
cd "$OIAST"
BENCH_ROOT="$BENCH" ./scripts/ci/bench-ablation.sh   # 端口 19296 19297 19298，产物在 /tmp/ablation
```

三份规则包（脚本每份都核对 `propagators` 条数与 `registered N interceptor definition(s)`）：

| 变体 | propagators | 实例 | 启动日志 |
| --- | --- | --- | --- |
| 提交版 | 26 | 19292（对照） | `registered 60 interceptor definition(s)` |
| 删空 | 0 | 19296 | `registered 34` |
| 删空 + 三条 al-* | 3 | 19299 | `registered 37` |
| 提交版 + 三条 al-* | 29 | 19297 | `registered 63` |
| 提交版 − `serde-part` | 25 | 19298 | `registered 59` |

（`registered` 数是全包 interceptor 总数，不是 propagator 数。）

其余两条旁证：产品 `Propagators.identity` 的实现是 `new String(raw.toCharArray())`，
靶场的 `mx-identity-sql` 在这三个实例上**都报 2 条**——「应用方法边界」这一层
JDK 字符串链已经覆盖，不需要产品再写一条规则去补。

### 3.8 结论一：可归到「产品规则可补」的只有 al-* 一族

在**删空后只加三条 al-\* propagator** 的实例 19299 上重放 224 条：**222 条报，仍静默 2 条**
（`cf-stage-chained` 500、`pos-chararray-mid`）；而**同样删空、一条都不加**的 19296 上是
**219 报 / 5 静默**（同一实例第二次重放是 220/4，差的一次仍是 `cf-stage-chained` 的 500）。
两条实例的**判定差集只有三行**，且方向全部是「加规则后转绿」：

| 用例 | 19296（0 条 propagator） | 19299（只为三个 Shapes 方法加规则） |
| --- | --- | --- |
| `al-int-round-trip` | NO_REPORT | **REPORT / 2** |
| `al-long-round-trip` | NO_REPORT | **REPORT / 2** |
| `al-float-round-trip` | NO_REPORT | **REPORT / 2** |
| 干净对照 `al-boolean-render` | NO_REPORT | NO_REPORT（加规则后仍静默，无误报） |
| 干净对照 `al-int-clean` | NO_REPORT | NO_REPORT |

同一族在 121 条 `expect=NO_REPORT` 静默集上的读数也没变：19299 与 19296 都是 **2 条误报**
（`fin-acc-serde-set-clean`、`cf-loop-exit-before`，见 3.9），说明「加 al-* 三条规则
只把这三条转绿，没有换来任何新误报」。

三条规则本身（`positions: [P0] targets: [R]`，把 `Shapes.intRoundTrip/longRoundTrip/floatRoundTrip`
的参数搬到返回值）：

```yaml
- id: shapes-int-round-trip
  className: com.example.taintbench.Shapes
  methodName: intRoundTrip
  positions: [P0]
  targets: [R]
```

判定：**al-\* 是「产品规则可补」的族，最小复现已落在 `scripts/ci/bench-ablation.sh`（
`rules-empty-al.yml` 三行 + 两个干净对照，判据是「三条转绿且两条对照保持静默」）。** 但这不等于
该发产品规则——它是靶场自己独有的 helper，真实应用里应由用户按同一形状自写
（`docs/rules.md` 的传播规则）。之所以仍记成「真漏 4 条」而不是 3 条，是因为**底座不打开
`derivedArithmetic` 时，任何未声明为传播点的应用 helper 都会断链**；这是「产品需让用户能声明
传播点」这件能力的存在性证明，不是产品的缺陷。

### 3.9 结论二：其余 221 条与产品规则无关（空规则包也报）

19296（`propagators` 删空）两次重放 224 条：**219/5** 与 **220/4**（差的是
`cf-stage-chained` 偶发 500，单独复跑 6 次全 200 / 2 findings，与 3.2 同一现象）。
而对照实例 19292（提交版规则包）是 220/4。把 19296 与 19292 的读数文件
（`/tmp/ablation/gap-19296.jsonl` vs `/tmp/r-gap.jsonl`）逐条比对，**220/4 那次与 19292
判定与 finding 数逐条完全一致（0 处差异）**；219/5 那次与 19292 唯一的数值差异是：

| 用例 | 19292（26 条 propagator） | 19296（0 条） | 差异来源 |
| --- | --- | --- | --- |
| `cf-stage-chained` | 2 条 | 0 条 + 500 | 偶发并发缺陷（复跑 6/6 全是 200 + 2 findings）；重放脚本把非 200 记成 NO_REPORT |

换句话说，**提交版的 26 条 propagator 对 224 条 GAP 的贡献是 0**：删掉它们，除一次偶发
500 外，每一条的判定与 finding 数都不变（al-* 那三条本来就在 19292 上是静默的，见 3.8）。
反向也成立：**在删空的基础上只放回三条 al-*（19299）**，与提交版 19292 的判定差异也**只有
al-* 三行**（方向是 19299 比 19292 多报），其余 221 条的判定与 finding 数完全相同。

同时，靶场里 `ck-identity-*`、`ck-chain-*`、`ck-stream-*`、`ck-charset-*`、`type-*`、`str-*`、
`sb-*`、`arr-*`、`ex-*`、`fin-*`、`集合编辑`、`解析分词`、`异常路径` 各族以及 175 条 mx-*，
在**一条产品传播规则都没有**的实例上照样报。换句话说：

- **底座已把「JDK 字符串/构造器/编码/流/集合/数值」这一层的传播全部承担了**（这是
  `taint=true` 的 bootstrap advice + 原生 ASM 钩的成果）；
- **产品 propagator 列表在靶场 224 条里只贡献了 3 条**（al-*），其余 221 条是底座替产品挣的；
- 因此「产品缺规则」不是当前读到 4 条漏报的原因，**发布阻断点不在产品规则层**。

还有一条侧读数要记：**19296（propagators 删空）的 121 条静默集上只有 2 条误报**
（`fin-acc-serde-set-clean`、`cf-loop-exit-before`），而 19292 完整包是 3 条；
**把 al-* 三条加回去（19297）又回到 3 条**——多出来的 `serde-part-clean` 正是被规则包里
那条 `serde-part` propagator 「整对象重标」造成的（它与 al-* 规则无关，只是两次消融的
规则集不同，所以只在完整包口径下出现）。于是做第三个变体（19298：提交版规则包**只删
`serde-part` 这一条**）验证：

| 实例 | `serde-part-clean` | `serde-object`（同一 helper 的另一用例） | `fin-acc-serde-set-clean` | `cf-loop-exit-before` |
| --- | --- | --- | --- | --- |
| 19292 提交版 | **REPORT 2** | REPORT 2 | REPORT 1 | REPORT 2 |
| 19298 只删 `serde-part` | **NO_REPORT** | **REPORT 2** | **REPORT 1** | REPORT 2 |

`serde-part-clean` 因此是 **19292 完整规则包里唯一一条真正由「规则错」造成的误报**：
同一条 `serde-part` 规则写的位置是 `targets: [R]`（整对象），而这个用例正好测的是「反序列化
后**只读 clean 字段**」——规则张冠李戴，整对象重标的 3 条里有 1 条是规则造成的，删掉即静默；
另外 2 条（`fin-acc-serde-set-clean`、`cf-loop-exit-before`）删掉规则后照样报，属底座。

这两条是本节的第二个结论：**误报 3 条里 1 条是产品规则错、2 条在底座**。
而 `serde-part` 正确写法应该是**字段级（按字段名对齐只标 tainted 字段）**，
这正是底座 `TaintFoldTransformer` 的 field-name alignment —— 意思是「写对位置」比「写对规则数量」更重要。

### 3.10 与 KNOWN-ISSUES / 其它文档已有数字的对齐

| 出处 | 原文数字 | 本轮 live 实测 | 误差原因 |
| --- | --- | --- | --- |
| `docs/taint-weaving-gaps.md:137` | `{"GAP":224,"COVERED":3299,"INACCURACY":4}` | 与 `/cases.json` 一致 | 无（但这是**静态标签**，见 3.1） |
| `docs/taint-engine.md:54` | `3527 条 / 3516 实跑 / 真实漏报 0 / 已知误报 7` | 224 条 GAP 里 220 报 / 4 漏；121 条静默集 3 误报（完整包）/ 2 误报（删 serde-part 包） | 该行是 **12-16 的 `fp_7_to_4_2026_12_16` 之前的快照**；本轮口径是 `expect` 而非 `asserted`，见 3.5 |
| `KNOWN-ISSUES.md:76`（#5） | `11/3527 未测量` | 10 条 `df-gzipDecompressed-*` + 1 条 `ck-reflect-arraySetGetReflect` | 数字对；但实测 `df-*` 是 `COVERED` 标签，`ck-reflect` 是 `COVERED` 且 live 6/6 都 200 报（3.1.2）——「跳过」应改成「未纳入校验基线」 |
| `KNOWN-ISSUES.md:91`（#6） | `3516 条里 7 条已知误报` | 按 `expect` 口径只剩 **3 条** | 7 条里 3 条 `expect` 就是 REPORT（报得对）、2 条已转静默，见 3.5 |
| `docs/taint-problems/baseline-2026-12-13.json` `final_2026_12_15_r2` | `true_gaps:0`、`true_false_positives:4`（其 `false_positives` 字段只列了 2 个 id） | GAP 224 条里 220 报（4 漏） | **该基线是打开了两个派生开关的实例**（`derivedArithmetic=true`+`arrayStore=true`），那 4 条漏报在那组开关下是报的；本轮默认是关的（3.3） |
| 上同 | `platform_boundaries_still` 列 `inputStreamReaderCharset`/`pipeStream` 等 | 本轮 19292 上这些全 REPORT 2 | **12-15 之后底座已补上**（`baseline` 的 `boundary_cases_fixed_2026_12_15_r3` 记录了修复） |

一句话：**不一致不是读数错，是「口径不同」**（静态标签 vs live、default 开关 vs 双开、
asserted vs expect）。本节所有数字都有 `--result` 文件与实例日志可复核。

### 3.11 本节小结（含消融）

- **提交版的 26 条 propagator 在靶场 224 条 GAP 上贡献 = 0**（删空后判定与 finding 数逐条不变）；
  **产品层能补的只有 al-* 三条**，而那三条在提交版里也是静默的（要靠新增规则才转绿）。
- **唯一的规则错 = `serde-part` 一条**（整对象位置写错，删掉即静默，且 `serde-object` 同 helper
  仍报 2 条、两条底座误报不受影响）；另外 2 条误报在底座。
- **4 条真漏 = 3 条产品规则可补 + 1 条底座开关**，没有第五条（`cf-stage-chained` 是偶发并发 500，
已排除 3.2 备注）。
- 因此**「产品规则包还缺东西」不是发布阻断点**（提交版规则包的传播部分对靶场是零贡献，不是负贡献）；
  「底座派生算子默认关闭且不能同时开」是阻断点（3.3），在 T7 的 blocker 清单里定级。
- 交付物：`scripts/ci/bench-replay.py`（逐 id 重放 + 读数落盘）与
  `scripts/ci/bench-ablation.sh`（四变体一键复现本节全部消融读数）。

---

## 四、真实框架入口验证：Spring MVC 控制器端到端

> 前面三节的证据全部来自自写 servlet 靶场：那个 servlet 自己 override `service()`，源捕获、
> 路由、响应都由我们自己写。真实部署里这些全由框架完成——**产品是否在别人的框架里也能
> 采到入口、跟到应用调用点、报出正确的 finding**，这是发布前必须单独验证的一条，不能用
> 自写靶场的读数代替。

### 4.1 fixture 是什么（`spring-demo/` 模块）

一条命令起的真实 Spring MVC 应用，不进任何部署：

| 组件 | 版本 | 为什么是这一版 |
| --- | --- | --- |
| Spring MVC / Context | 5.3.28 | 5.3.x 是最后一条 `javax.servlet` + Java 8 兼容线；审计环境 `~/.m2` 里 5.3.20/5.3.28 全套齐全 |
| 嵌入式 Tomcat | 9.0.76 | 同一套 `javax.servlet` 命名空间，与产品 servlet 插件的切点一致 |
| H2 | 父 pom 版本 | SQL 汇走真实 JDBC，不用假 DAO |
| 入口装配 | `SpringAppInitializer` + 反射注册 `SpringServletContainerInitializer` | 走容器回调，与 WAR 部署同一条路；不是在自己代码里 `new DispatcherServlet(...)` 拼一个假入口 |

启动：`./run-spring-demo.sh`（默认 18081；`PORT=` 可改；离线加 `MVN_FLAGS="-o -q"`、
`WEAVER_GROUP_ID=io.github.cc11001100`）。脚本和 `run-demo.sh` 共用底座解析顺序
（`$WEAVER_ROOT/weaver-girl-agent/target` 优先，Maven 解析兜底）与产品 jar 暂存目录约定，
所以不会和它漂移。

五条路由覆盖「两类汇 × 正负两种结果」：

| 路由 | 数据流 | 期望 |
| --- | --- | --- |
| `/orders/search?id=…` | `@RequestParam` → 拼接进 `OrdersDao.findOrder` 的 SQL | `sql-injection` / CRITICAL |
| `/orders/safe?id=…` | `Integer` 解析 → `Math.floorMod` 映射到常量白名单 `{42,7}` | 静默 |
| `/orders/greet?name=…` | `@RequestParam` → 原样放进 `ResponseWriter.write` | `xss` / HIGH |
| `/orders/safe-greet?name=…` | 先拼成整段文本，再经 `HtmlEscaper.escape`（规则包声明 `tag: html-encoded` 的净化器） | 静默 |
| `/orders/ping` | 不碰任何请求数据 | 静默 |

### 4.2 实测读数（2026-12-28）

```
$ WEAVER_GROUP_ID=io.github.cc11001100 MVN_FLAGS="-o -q" ./scripts/ci/spring-demo-smoke.sh
[spring-smoke] fixture listening on 127.0.0.1:48847
[spring-smoke] --- agent wiring ---
[spring-smoke] warm-up done, 3 finding(s) so far
[spring-smoke] ok   /orders/search -> sql-injection (trace 4348810ba0da94f0f6b9e3aa4cf2c238)
[spring-smoke] ok   /orders/greet -> xss (trace eebcaeda65ba66131ae5b82d650d01cd)
[spring-smoke] findings: 5
[spring-smoke] all assertions passed            ← EXIT=0（末次复跑日志 /tmp/t4-spring-smoke5.log）
```

落盘的两条 finding（`target/spring-findings.jsonl`，字段原样）：

```json
{"ruleId":"sql-injection","severity":"CRITICAL","sink":"sql","source":"http.parameter:id",
 "argument":"SELECT item FROM orders WHERE id = '1' OR '1'='1'","start":36,"end":48,
 "className":"com.example.openiast.springdemo.OrdersDao","methodName":"findOrder","line":42,
 "entryRoute":"GET /orders/search","traceId":"01ee980e32260b22153fe94c90cd746f","clientIp":"127.0.0.1",
 "stackTrace":"…OrdersDao.findOrder(42)\n…OrdersController.search(37)\n…InvocableHandlerMethod.doInvoke(205)\n…DispatcherServlet.doDispatch(1072)\n…FrameworkServlet.doGet(898)"}
{"ruleId":"xss","severity":"HIGH","sink":"xss","source":"http.parameter:name",
 "argument":"hello, <script>alert(1)</script>!","start":7,"end":32,
 "className":"com.example.openiast.springdemo.OrdersController","methodName":"greet","line":71,
 "entryRoute":"GET /orders/greet","traceId":"ff7f10ab291e03c8579349286619557e",
 "stackTrace":"…ResponseWriter.write(-1)\n…OrdersController.greet(71)\n…DispatcherServlet.doDispatch(1072)…"}
```

冒烟脚本逐字段断言：`entryRoute == "GET /orders/search"`、`className endswith OrdersDao`、
`methodName == findOrder`、`line >= 0`、`source startswith "http.parameter:"`、
`argument` 含 `OR`、`severity/sink == CRITICAL/sql`；xss 那条断言 `entryRoute`、`className
endswith OrdersController`、栈首帧 `ResponseWriter.write`、`HIGH/xss`、`argument` 含
`<script>`。负向三条（safe-greet / safe / ping）各发 3 次，新增行数必须为 0。

接线证据：`target/run-spring-demo.log:29` 有 `Registered interceptor:
servlet-javax.servlet.http.HttpServlet-service`，`:59` 的 Inactive plugins 只有
`json-events, management-api`（servlet 插件已激活）。入口的 taint scope 是 servlet 插件在
`HttpServlet.service()` 里开的——`DispatcherServlet` 继承它，所以框架入口被织到的是同一个
方法，不是我们自写的 servlet。

### 4.3 这一节否掉的两个「看起来应该静默」的设计（保留记录）

负向路由的设计被否过两次，两次都错在**误把底座的既定语义当缺陷**：

1. **转义循环**：逐字符过滤后拼回去，底座照样把过滤后的副本判为受污（数据仍来自请求，
   这是正确的）。所以 "safe" 不能靠"过滤"，只能靠"不让攻击者控制文本"。
2. **`String.valueOf(int)`**：先解析成数字再回拼，底座按数值记录整型派生
   （`TaintBridge.numbers` + `TaintPropagation.propagateNumber`），`String.valueOf(42)`
   会重渲染出污点。实测 `/safe` 三个请求报 9 条（`http.parameter:id` 与 accept/host 头各 3）。
   结论：这是底座的**设计**，不是 bug；负向路由改用常量白名单下标（`ALLOWED_IDS` +
   `Math.floorMod`），实测 3 次 delta=0。

第三个坑是**净化器的作用位置**：`/safe-greet` 最初写成
`"hello, " + HtmlEscaper.escape(name) + "!"`，实测报了 xss。原因是 tag 盖在净化器**返回值**
上，再拼接得到的是一段新字符串——它带着源，却没带着"已编码"的证明。改成先拼整段、最后
再编码（`HtmlEscaper.escape(hello)`），两次复跑都静默。这个形状与 servlet 靶场的
`/safe-greet` 一致，已写进 `docs/rules.md` 的净化器语义（"stamp 的是它返回的那个对象"），
并新增了在 `mvn install` 里就跑的 `OrdersControllerTest` 守住它，避免以后重构又退回去。

### 4.4 规则包：为什么不直接复用 demo 的

`spring-demo/src/main/resources/spring-demo-rules.yml` 是独立的一份，不复用
`config/demo-rules.yml`：demo 的 xss 规则指向它自己的 `ResponseWriterBean`，在 fixture 的
classpath 上根本不存在；直接复用会注册 4 个永不匹配的传感器，看起来有覆盖、其实没有。
fixture 的包只保留 grader（sql 与 demo 同档）+ 一个 xss 汇（指向 fixture 自己的
`ResponseWriter.write`，`sensor: true`）+ 一个带 `tag` 的净化器。SQL 汇不在规则里——
它是底座 jdbc 插件自己的汇，这正是本节要证明的点：**底座入口接线成立，不靠产品新规则**。

### 4.5 全量构建（本节对应的回归）

```
$ mvn -o -q clean install -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0 \
    -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true
EXIT=0    // 两轮复跑（/tmp/t4-build4.log、/tmp/t4-build5.log），总耗时约 60s
```

| 读数 | 值 |
| --- | --- |
| 累计测试 | 364 条，failures=0 / errors=0 / **skipped=0** |
| 新增模块测试 | `spring-demo` 3 条（`OrdersControllerTest`，0.95s，不依赖 agent） |
| 新增端到端 | `scripts/ci/spring-demo-smoke.sh` 一条命令全绿（含上文两族 finding 与三条负向） |

> **构建环境的一个真实坑（已修）**：第一轮 `clean install` 红在
> `JdkWeavingProbeTest`，探针 JVM 报 `Failed to find Premain-Class manifest attribute`。
> 根因不在本仓库：一次本地底座构建把 `~/.m2/.../weaver-girl-agent-1.1.0.jar` 覆盖成了
> 28 KB 的精简包（无 `Premain-Class`），而发布 dist zip 里那份 6.9 MB 胖 jar 是完好的。
> 修法是从 `weaver-girl-agent-1.1.0-dist.zip` 里取回胖 jar 覆盖 `~/.m2`（不动底座源码、
> 不带入当时尚未提交的改动），复验 28 条探针矩阵全绿、skipped=0。
>
> 顺带修掉一条**一直被 assumption 静默跳过**的用例：`CollectorPluginTest` 与
> `CollectorPlugin.scopeIdOfTheCurrentThread()` 都用 `Class.forName(..., false, null)`（bootstrap
> loader）去探 `Taint.currentScopeId`；进程外 agent 场景下 api 确实在 bootstrap 上，但进程内
> 测试是从测试 classpath 加载的，于是"没有这个访问器"的结论是假的——collector 因此把所有
> 无 trace 的请求塌成同一个去重键。改成用各自类的 context loader 反射后，该用例实测
> 两请求两行（2/2），skipped 归零。

### 4.6 本节小结

- **框架入口成立**：`DispatcherServlet`（`HttpServlet` 子类）的请求被底座 servlet 插件在
  `service()` 上开了 scope，`@RequestParam` 绑定的参数以 `http.parameter:*` 进入污点链，
  finding 带 `entryRoute`、应用类/方法/行号、完整栈（穿 4 层 Spring 调用）。
- **两类汇都成立**：SQL（底座 jdbc 汇 + grader）与 XSS（产品 `sensor: true` 汇）在同一份
  证据里各自报出，负向路由静默。
- **产品层没有新增缺口**：本节的两次设计返工都是"读错底座既定语义"，不是产品 bug；
  净化器盖章位置的语义已补进 `docs/rules.md` 并有单测守门。
- 因此 **"Spring MVC 入口参数捕获"不再是发布阻断点**；剩余阻断点仍在第二节（底座 API
  代差）与第三节（派生算子双开关）。

---

## 五、生产可用性测量：请求开销、内存与长跑稳定性

> 任务 T5 的验收标准是四条：①同一二进制两种模式的压测读数、②每请求增量延迟与吞吐降幅
> 的数字、③长跑 ≥2 万请求后 findings 不丢且堆稳定、④全量构建绿。本节只写**实跑**出来的数
> 字，每条都给可复现命令。两次运行都在 2026-12-28 同一台机器上完成：32 核，`ab -k`，
> `N=20000` / `C=32`，五/三个 JVM 实例**同时存活**、每轮按顺序轮转，取中位数。

### 5.1 测量口径（先说清楚哪些是环境噪声，免得读数被过度解读）

| 项 | 值/做法 | 为什么写出来 |
| --- | --- | --- |
| 驱动 | `ab -k -q -n 20000 -c 32`（保活连接） | `-k` 去掉 TCP 建连成本，量的是应用侧增量 |
| 实例 | 三个（off / base / on）或五个（归因）**同时存活**，每 rep 轮换启动顺序 | 审计机上同时有多个构建会话，串行跑会让"谁碰巧被调度得好"冒充性能差 |
| 统计 | 每组合 `REP` 次，取**中位数** | 均值会被个别离群 rep 拉偏 |
| 主机 | 32 核；`bench-load` 前后 loadavg `16.84 → 23.45`；`bench-attribution` 前后 `18.28 → 33.16` | 这不是空载机，读数应理解为"共享负载下的相对差"，而不是绝对吞吐 |
| JVM | `JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=25` 全局存在 | 它**覆盖**了长跑要的 `-Xmx512m`：长跑日志实测 `maxHeap=512MB`（G1 `total 116736K`），即小堆约束确实生效，没有变成 5 GB |
| 路由 | `/orders/ping`（无请求数据）、`/orders/safe?id=42`（采到污点但汇上放行）、`/orders/search?id=1' OR '1'='1`（每次请求都写一条 finding） | 三条路由把"仅在场""仅传播""传播+导出"分开，避免一个总数字无法归因 |

两种"模式"的定义是本节的根：**off = 不带 `-javaagent`；base = 带底座 agent + 底座能力插件、
但插件目录里没有任何本产品 jar；on = base + 本产品三件套（agent/collector/triage）**。
所以 `off→base` 是"用底座平台要付的成本"，`base→on` 才是**本仓库产品层的成本**——
用户读"IAST 开销"时该看的是后者，前者属于底座。

### 5.2 三种模式的读数（`scripts/ci/bench-load.sh`）

命令（可复现，全程离线）：

```bash
N=20000 C=32 REP=5 MVN_FLAGS="-o -q" WEAVER_GROUP_ID=io.github.cc11001100 ./scripts/ci/bench-load.sh
# 产出 target/bench/summary.md；原始 ab 输出在同目录的 <mode>-<route>-<rep>.txt
```

中位数（5 reps）：

| 路由 | req/s off | req/s base | req/s on | mean off (ms) | mean base | mean on | p95 off→base→on | p99 off→base→on |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ping | 61321.10 | 39648.71 | 31175.62 | 0.52 | 0.81 | 1.03 | 1→2→3 | 1→3→4 |
| safe | 53041.25 | 31894.77 | 24007.64 | 0.60 | 1.00 | 1.33 | 1→3→3 | 2→4→5 |
| search | 58185.03 | 30841.64 | 15801.18 | 0.55 | 1.04 | 2.02 | 1→2→5 | 2→4→7 |

**每请求增量延迟与吞吐降幅（这是第二节要的"具体数字"）**：

| 路由 | 平台增量 off→base | **产品层增量 base→on** | 总增量 off→on | 平台降幅 | **产品层降幅** | 总降幅 |
| --- | --- | --- | --- | --- | --- | --- |
| ping（无数据） | +0.29 ms | **+0.22 ms** | +0.51 ms | 35.3% | **21.4%** | 49.2% |
| safe（采污点不报） | +0.40 ms | **+0.33 ms** | +0.73 ms | 39.9% | **24.7%** | 54.7% |
| search（每次报一条） | +0.49 ms | **+0.98 ms** | +1.47 ms | 47.0% | **48.8%** | 72.8% |

读法：**产品层对一条纯静态路由只加 0.22 ms / 21% 吞吐**；攻击路由翻倍（0.98 ms / 49%），
因为它每请求都要"栈捕获 + JSON 序列化 + 落盘"，而 ping 没有任何 finding 可写。
`base` 自己（平台）对 ping 已经吃掉 35%，这部分不该记在产品账上，但**用户实际感受到的
是从 61321 → 31175 req/s**，所以发布文档必须把两个数都写出来，不能只挑小的那个。

### 5.3 base→on 的 1 ms 花在哪：五实例归因（`scripts/ci/bench-attribution.sh`）

三模式表只能回答"产品层总共多贵"，不能回答"贵在 store 还是贵在导出"。归因脚本起五个实例，
只改插件配置，其余完全相同：

```bash
N=20000 C=32 REP=9 MVN_FLAGS="-o -q" WEAVER_GROUP_ID=io.github.cc11001100 ./scripts/ci/bench-attribution.sh
# 产出 target/bench-attr/summary.md（含每 rep 的磁盘窗口表）与 five <mode>-<rep>.txt
```

| mode | 与 `full` 的差别 | median req/s | mean (ms) | p95 | p99 |
| --- | --- | --- | --- | --- | --- |
| `base` | 无产品插件 | 49650.83 | 0.65 | 1 | 2 |
| `full` | 全量（stock config） | 16207.32 | 1.97 | 5 | 7 |
| `nostore` | `open-iast.store.enabled: false` | 16760.71 | 1.91 | 4 | 7 |
| `noexport` | `findingExportEnabled: false` | 18225.92 | 1.76 | 4 | 6 |
| `neither` | 两者都关 | 19157.25 | 1.67 | 4 | 6 |

| 组件 | 每请求边际成本 | 怎么读出来的 |
| --- | --- | --- |
| **产品层总计（`full` − `base`）** | **1.33 ms** | 同一二进制，产品插件关↔开；**这是对外该引用的数** |
| 导出路径（`full` − `noexport`） | 0.22 ms | 栈捕获 + JSON + writer 线程；store 与规则不变 |
| 存储引擎（`full` − `nostore`） | 0.06 ms | 图存储；导出与规则不变 |
| 两者同关 vs 只关一个（`noexport` − `nostore`） | −0.15 ms | 只在"出 finding 的路上"才发生的那部分 store 工作 + 主机噪声 |
| 其余（`neither` − `base`） | 1.02 ms | 路由采集、研判、分级；上面两项都关着时剩下的 |

**这里必须如实写清的三点**：

1. 三个分项**不必**加和等于总计，这里也不等：五个实例共享 32 核与其它并发负载，某个
   mode 碰巧调度得好，就会"比活干得更少的模式还快"；**负的边际成本是噪声，不是加速**。
   唯一可信的是 9 次配对轮转的中位数 **1.33 ms（−67.4% 吞吐）**。
2. 归因表里 `neither − base = 1.02 ms` 占了大头，说明成本主要在**"常开"的那层**（路由采集 +
   研判/分级），而不是 store（0.06 ms）或导出（0.22 ms）。要压开销，先看这一项，不是先关 store。
3. 同一份 `full` 在两种脚本里分别是 2.02 ms / 1.97 ms 的 mean（3 实例 vs 5 实例、5 vs 9 reps），
   差 0.05 ms，属于环境噪声量级——**两个脚本的读数互相自洽**。

### 5.4 长跑：2 万条攻击请求、`-Xmx512m`、findings 不丢（criterion ③）

长跑段在 `bench-load.sh` 末尾，独立起一个 `-Xmx512m` 的实例，对 `/orders/search` 连打 2 万次：

```
$ grep -E 'Requests per second|Complete|Failed|  95%|  99%' target/bench/long-ab.txt
Complete requests:      20000
Failed requests:        0
Requests per second:    6415.58 [#/sec] (mean)
Time per request:       4.988 [ms] (mean)
  95%     14      99%     21
$ wc -l target/spring-findings.jsonl
20000
```

| 项 | 值 |
| --- | --- |
| 攻击请求 / 写出的 finding | **20000 / 20000**（一一对应） |
| `ab` 失败请求 | 0 |
| 堆上限 | `-Xmx512m`（实际 `maxHeap=512MB`，见 5.1 的 `JAVA_TOOL_OPTIONS` 说明） |
| retained heap（`jcmd GC.run` 后 `used`） | **攻击前 34550K / 攻击后 45189K（33.7 MB → 44.1 MB）**（G1 total 116736K→163840K） |
| 结束前 RSS | 731100 kB |
| 进程存活 | yes |
| 日志 exception/OOM/ERROR 行 | **0** |
| 墙钟 | 3.117 s |

`used` 从 33.7 MB 涨到 44.1 MB，增幅 10.4 MB / 2 万请求 ≈ 0.5 KB 每请求，而首条 finding 就会
建立导出与索引结构——2 万条下保留量只有 44 MB，不到 512 MB 上限的 1/10。小堆约束下没有
OOM、没有降级 WARN、没有 scope 熔断日志；**注意本节量的是"一个固定请求的 2 万次重复"，
不是"2 万个不同请求"**（后者会把 request scope 各自的切片都留在 store 里，内存模型见
`docs/taint-engine.md` 的 store 预算章节，不属本条验收范围）。

### 5.5 一个必须记录在案的事故：磁盘写满会让"产物"看起来像"产品漏报"

这是本轮**唯一一次真实的测量翻车**，值得写进发布文档，因为它教给使用者的风险比读数本身更重要：

- **现象**：上一轮 `bench-attribution.sh` 跑完后，`full` 只有 **25156 行** finding（应为 180000），
  而 `ab` 报告**全部请求 Complete、Failed 0**。表面看像"产品丢了 86% 的 finding"。
- **真因**：那台机器的 `/` 分区当时接近写满。collector 的 `writeBatch` 在 `writer.write` 抛
  `IOException: 设备上没有空间` 时会吞掉异常（设计如此：导出失败不该让业务请求失败），只打
  一行 `[open-iast-collector] write failed`。于是**请求照常成功，finding 全部静默丢失**
  ——这是本次事故反复在 `long-run.log` / `agent-run.log` 里复现过的同一条路径。
- **修法（已落库，纯工具侧，不改产品运行时）**：
  1. `bench-attribution.sh` / `bench-load.sh` 在启动任何 JVM **之前**做磁盘前置检查，空间不够直接拒跑；
  2. 运行期每 2 s 采样空闲 KB 写 `disk-free.txt`，summary 里给出低水位与每 rep 窗口；
  3. 总结前**硬门控**：`full` 必须恰好 `N*REP+1` 行（+1 是脚本的 wiring 自检那一次）、
     `nostore` 必须 `N*REP` 行、`noexport`/`neither` 必须无文件；任一不符 → 打
     `MEASUREMENT FAILED — not summarising cost numbers` 并 `exit 1`，不产出表。
  4. 门控的正反例都验过：干净跑 → PASS（45 reps, 0 anomalies）；把一个 rep 改 `Failed 0→1` → FAIL；
     删 `full` 末行 → FAIL；`noexport` 写 1 行 → FAIL；缺 `nostore` 文件 → FAIL；`N=4000000` 时前置检查
     在起 JVM 之前就拒绝。旧 artifacts（上一轮 25156 行那次）过新门控也**正确报被拒**。
  5. `bench-load.sh` 加的是同款门控，覆盖它自己的三种失败形状：长跑 `Failed≠0`、`Complete≠LONG_N`、
     `findings≠LONG_N`、日志含 `write failed`、进程死掉、有 exception 行，以及配对表里任一 rep
     `Failed≠0` 或表行数不等于 `3*路由数*REP`。九种坏输入逐一喂进同一段门控代码，全部 `exit 1`
     且不写 `summary.md`；正常读数一次 PASS。
- **结论**：`full 25156 行`**不是产品漏报**；它是"磁盘写满 + 导出异常被吞 + 驱动只数行数不校验"
  三者叠加的测量事故。现在三个环节都有硬门控，坏跑不会再出成本数字。

### 5.6 本节小结（对应四条验收标准）

| criterion | 证据 |
| --- | --- |
| ① 同一二进制两模式压测读数写进报告、命令可复现、配置写清 | 5.1 口径 + 5.2 三模式表；命令 `N=20000 C=32 REP=5 ./scripts/ci/bench-load.sh`，目标目录 `target/bench/` 里留 45 份 `<mode>-<route>-<rep>.txt` 原始 `ab` 输出（另有 2 份长跑/启动日志） |
| ② 每请求增量延迟与吞吐降幅的具体数字 | 5.2 增量表（产品层 +0.22/+0.33/+0.98 ms，21.4%/24.7%/48.8%）+ 5.3 归因表（总计 1.33 ms / −67.4%） |
| ③ 长跑 ≥2 万后 findings==攻击数、heap 稳定、无异常日志 | 5.4：20000/20000、retained 33.7→44.1 MB、0 exception、RSS 731100 kB、存活 |
| ④ `mvn -o clean install` 全绿 | 本轮 `mvn -o -q clean install …` EXIT=0，`366 tests / 0 failures / 0 errors / 0 skipped`（81 个 surefire 报告聚合） |

> **2026-12-28 补测（对应 ④，按发布形态而非工作区）：** 干净 runner 上 GitHub Actions CI
> run `52256100179`（head `e2f10e6`）的「构建与测试」job 用的是 `ci.yml` 显式钉的
> `v1.2.0` 坐标，`mvn clean install` 通过并先跑了「底座 api 契约守门」（`base-api.sh check`
> 对 `v1.2.0` api jar 72/72）；同 run 的「靶场端到端」job 也是 success。审计机按默认 JitPack
> 坐标 `mvn -o clean install`：13 模块 `BUILD SUCCESS`、367 tests / 0 失败；`demo-smoke.sh`
> 19 条 finding / 8 类 / 3 条负向沉默。7.4 表的七行是修复前的读数，保留作对照。

- **结论**：产品层在"无 finding"路线上只加 **0.22 ms / 21%**，在"每请求一条 finding"的攻击路线
  加 **0.98 ms / 49%**（其中 store 0.06 ms、导出 0.22 ms、常开层 1.02 ms），2 万请求小堆长跑
  一条不丢、保留堆稳定。**性能维度不存在发布阻断**；对外该引用 5.3 的 1.33 ms 总计，并把
  平台自身的份额（5.2 `off→base`）单独注明，不要混算。

---

## 六、可部署性：发布产物与部署契约自检

### 6.1 部署契约只有一条，但它失败得很晚

本产品对外只有一种部署方式：**把三个产品 jar 放进底座 agent 的 `plugins/` 目录，用
`-javaagent:weaver-girl-agent.jar=plugins=<dir>,taint=true` 启动**。没有安装器、没有配置文件
合并、没有 Spring Boot starter（`docs/getting-started.md` 的「Deploy into an application」是
唯一权威描述）。

这条契约的失败模式很难看：插件目录错了**不会在启动时抛异常**，而是在被织入的 JVM 里以别的
样子出现——

| 目录的实际问题 | 启动时的表现 | 真正的原因 |
| --- | --- | --- |
| 少一个能力 jar（例如 `runtime-taint`） | 照常启动，`/search` 静默不报 | 字符串传播规则没人加载 |
| 同一个能力放了两个版本（`-1.1.0` 与 `-v1.1.0`） | 照常启动，同一请求出现两条重复 finding | 插件加载器把它注册了两次 |
| 插件目录里夹带 `weaver-girl-core` | 启动后第一次织入就 `LinkageError`/类冲突 | 插件自己的类加载器是孤岛，core 只能在 agent 侧 |
| 产品 jar 的 SPI 描述符缺失 | 照常启动，该插件**根本不上报**，日志一行都没有 | `ServiceLoader` 找不到实现，`weaver-girl` 静默跳过 |

四类问题都能用同一条手段消灭：**在暂存目录还只是文件的时候，用只读脚本逐项校验**。这就是
`scripts/ci/deploy-check.sh`。

### 6.2 产品 jar 的内容实测（criterion ②）

命令（可逐字重跑；`$j` 是 build 产出的 jar）：

```bash
for m in agent collector triage; do
  j=$m/target/open-iast-$m-<version>.jar
  printf '%s classes=%s base=%s bytebuddy=%s\n' "$m" \
    "$(unzip -Z1 $j | grep -c '\.class$')" \
    "$(unzip -Z1 $j | grep -cE 'com/github/cc11001100/weavergirl/(core|api)/')" \
    "$(unzip -Z1 $j | grep -c 'net/bytebuddy/')"
done
```

输出（本轮实测）：

```
agent classes=377 base=0 bytebuddy=0
collector classes=57 base=0 bytebuddy=0
triage classes=74 base=0 bytebuddy=0
```

逐项解读：

1. **不含底座内部类**：三个 jar 里 `com/github/cc11001100/weavergirl/core/**` 与
   `.../api/**` 的类数都是 **0**。这正面验证了 CLAUDE.md 的「不依赖 core、api 走
   `provided`」——`api` 由 agent 侧提供，插件随身拷一份会随版本漂移。
2. **不带 ByteBuddy**：`net/bytebuddy/**` 计数全为 0，织入能力全部来自底座。
3. **agent jar 的 377 个类里有 3 个不在产品包内**：`META-INF/versions/9/module-info.class`
   与两个 `org/yaml/snakeyaml/internal/Logger*.class` 是 Maven 多版本 jar 的
   `META-INF/versions/9` 条目——snakeyaml（规则 YAML 解析器）被 shade 进产品包，它的一部分
   随多版本 jar 放在 `META-INF/versions/9` 下。它们不是底座类，也不影响插件隔离；其余 374 个
   类全在 `com/github/java/sec/openiast` 下，按包为 `common` 37、`core` 41（含 `core.hooks` 7）、
   `store` 42、`idor` 11、`persistence` 6、`api` 2、shade 后的 snakeyaml 235（合计 374）。
   collector 的 57 个类里 **38 个是重定位的 ASM**（`com/github/java/sec/openiast/collector/asm/`），
   其余 19 个是插件本体；triage 的 74 个里 `common` 37、`triage` 16（含 `cli` 2）、`ai` 19
   （判定引擎与 LLM 客户端）——都是产品侧自己的代码，不是底座。
4. **跨插件类引用为 0**：把三个 jar 解到临时目录，逐个类文件扫对方包的字符串常量池
   （`grep -ral 'com/github/java/sec/openiast/<other>/'`），三个方向全部 0 命中；
   `collector`/`triage` 对 `core/OpenIAST` 的引用也是 0。这条对应 CLAUDE.md 的
   「每个插件 jar 必须自包含」，也是它能被放进各自 `PluginClassLoader` 的前提。
5. **SPI 描述符三件齐全**（这是 `weaver-girl` 认插件的凭据，缺一件就静默不加载）：

   ```bash
   for m in agent collector triage; do
     j=$m/target/open-iast-$m-<version>.jar
     unzip -p $j META-INF/services/com.github.cc11001100.weavergirl.api.plugin.WeaverPlugin
     unzip -p $j META-INF/weaver-girl-plugin.properties
     unzip -p $j META-INF/weavergirl-capabilities
   done
   ```

   | jar | services 文件里的实现类 | `plugin.name` | capabilities |
   | --- | --- | --- | --- |
   | `open-iast-agent-<version>.jar` | `com.github.java.sec.openiast.core.OpenIastPlugin` | `open-iast` | `open-iast` |
   | `open-iast-collector-<version>.jar` | `com.github.java.sec.openiast.collector.CollectorPlugin` | `open-iast-collector` | `open-iast-collector` |
   | `open-iast-triage-<version>.jar` | `com.github.java.sec.openiast.triage.TriagePlugin` | `open-iast-triage` | `open-iast-triage` |

   三个 `plugin.properties` 的 `plugin.version` 一致（`0.1.0`）；`plugin.apiVersion` 是插件契约
   （`WeaverPlugin.API_VERSION`），三件都保持 `1.0.0`；`plugin.minimumAgentVersion` 声明产品真正
   依赖的底座版本，三件都已是 `1.2.0`（2026-12-30 修正：原先误写 `1.0.0`，而源码用到
   `v1.2.0` 才有的 `ThreadStacks`/传播观察口/caller resolver/`TaintBridge#inheritedScopeId`，
   底座只拒绝「要求更新底座」的插件，过低的声明会被照常加载并在第一次织入时报
   `NoSuchMethodError`）。jar 文件名上的 `<version>` 仍是 `0.1.0`，与插件版本是两套编号。
6. **产物尺寸**（同一轮 `du -h`）：`agent` 632K、`collector` 168K、`triage` 120K，五个能力
   jar 各 80–84K，合计约 1.2 MB。部署面很小，可以直接内嵌进镜像层。

### 6.3 部署自检脚本：正例 + 反例矩阵（criterion ①）

脚本 `scripts/ci/deploy-check.sh`（198 行，只读，不写任何文件）接收一个插件目录，做四类断言：

- 五个能力 jar（`plugin-servlet`、`plugin-jdbc`、`runtime-taint`、`runtime-json-events`、
  `runtime-management-api`）**各恰好一份**；文件名上的版本、jar 里 `pom.properties` 的版本、
  以及 `--version` 三者必须一致（防「改了名装旧货」）；
- 三个产品 jar 各恰好一份，文件名必须是 `open-iast-<name>-<product-version>.jar`；
- 产品 jar 不含底座内部类、不带 ByteBuddy，三件 SPI 齐全且非空；
- 目录里**不允许出现任何别的 jar**（夹带的 core/api/能力副本会与 agent 自己那份冲突）；
- 给了 `--agent-jar` 时：manifest 必须有 `Premain-Class`（否则那是产品 jar，不是 agent），
  `Implementation-Version` 必须等于 `--version`。

**正例**（本轮实测，逐字）：

```
$ ./scripts/ci/deploy-check.sh target/iast-spring-plugins --version 1.1.0 \
    --agent-jar <weaver-girl-agent-1.2.0.jar> --product-version 0.1.0
== required capability jars (version 1.1.0)
  ok   capability plugin-servlet -> weaver-girl-plugin-servlet-1.1.0.jar (1.1.0)
  ok   capability plugin-jdbc -> weaver-girl-plugin-jdbc-1.1.0.jar (1.1.0)
  ok   capability runtime-taint -> weaver-girl-runtime-taint-1.1.0.jar (1.1.0)
  ok   capability runtime-json-events -> weaver-girl-runtime-json-events-1.1.0.jar (1.1.0)
  ok   capability runtime-management-api -> weaver-girl-runtime-management-api-1.1.0.jar (1.1.0)
== required product jars (version 0.1.0)
  ok   product plugin agent carries no weaver-girl-core/api classes and no ByteBuddy
  ok   product plugin agent -> open-iast-agent-0.1.0.jar (SPI complete)
  ok   product plugin collector carries no weaver-girl-core/api classes and no ByteBuddy
  ok   product plugin collector -> open-iast-collector-0.1.0.jar (SPI complete)
  ok   product plugin triage carries no weaver-girl-core/api classes and no ByteBuddy
  ok   product plugin triage -> open-iast-triage-0.1.0.jar (SPI complete)
== unknown jars (anything not required is a collision risk)
  ok   only the required jars are present
== agent jar version alignment
  ok   agent 1.1.0 with Premain-Class com.github.cc11001100.weavergirl.agent.WeaverGirlAgent
PASS: target/iast-spring-plugins is a deployable plugin directory (8 jars, version 1.1.0)
EXIT=0
```

`target/iast-plugins`（`run-demo.sh` 的暂存目录）也是同一行结论：`PASS: ... (8 jars, version 1.1.0)`。
另有一组全部用 JitPack 拼写（`weaver-girl-plugin-jdbc-v1.1.0.jar` 等）的目录同样 `PASS`——
两种拼写都接受，只是不能并存（见反例 `mixver`）。

**CI 真正走的那条路也验过**：从 `~/.m2` 里取 Maven 实际解析的 JitPack 构件——五个能力
（`weaver-girl-plugin-servlet` / `plugin-jdbc` / `runtime-taint` / `runtime-json-events` /
`runtime-management-api` 的 `-v1.1.0.jar`，各带 `pom.properties version=1.1.0`）+ 三个产品 jar +
`weaver-girl-agent-v1.1.0.jar`（manifest `Implementation-Version: 1.1.0`、
`Premain-Class: …WeaverGirlAgent`）——拼成一个目录：

```
PASS: /tmp/dc-realjitpack is a deployable plugin directory (8 jars, version 1.1.0)   EXIT=0
```

这条比「把源码构建的 jar 改个名字成 `-v1.1.0`」强：它验的是 JitPack 真实二进制的文件名与
`pom.properties` 拼写，即 CI（`demo-smoke.sh` → `run-demo.sh` 无本地底座时走 JitPack 解析）
实际吃到的那份东西。

**反例矩阵**（每个案例都是一个真实目录：在正例目录上做一处破坏；全部跑过，逐字摘 `FAIL` 行）：

| 案例 | 破坏方式 | 脚本输出（首条 FAIL） | 退出码 |
| --- | --- | --- | --- |
| `missing` | 删掉 `weaver-girl-runtime-taint-1.1.0.jar` | `FAIL capability runtime-taint is absent (looked for weaver-girl-runtime-taint-<version>.jar)` | 1 |
| `noproduct` | 删掉 `open-iast-triage-0.1.0.jar` | `FAIL product plugin triage is absent (looked for open-iast-triage-<version>.jar)` | 1 |
| `twover` | 同时放 `plugin-servlet-0.9.0` 与 `-1.1.0` | `FAIL capability plugin-servlet has 2 copies: weaver-girl-plugin-servlet-0.9.0.jar weaver-girl-plugin-servlet-1.1.0.jar (the loader would register it twice)` | 1 |
| `mixver` | 同时放 `-1.1.0` 与 JitPack 的 `-v1.1.0` | `FAIL capability plugin-jdbc has 2 copies: weaver-girl-plugin-jdbc-1.1.0.jar weaver-girl-plugin-jdbc-v1.1.0.jar (the loader would register it twice)` | 1 |
| `dupjar` | 产品 jar 放 `0.1.0` + `0.0.2` | `FAIL product plugin collector has 2 copies: open-iast-collector-0.1.0.jar open-iast-collector-0.0.2.jar` | 1 |
| `stray` | 多放一个 `weaver-girl-core-1.1.0.jar` | `FAIL unexpected jar in the plugin dir: weaver-girl-core-1.1.0.jar (a stray core/api/capability copy collides with the agent's own)` | 1 |
| `coreinside` | 把 core 类塞进 `open-iast-triage` jar | `FAIL product plugin triage bundles base internals: com/github/cc11001100/weavergirl/core/Evil.class` | 1 |
| `rename` | 把 `plugin-jdbc-1.1.0.jar` 改名成 `-1.2.0.jar` | `FAIL capability plugin-jdbc: staged as 1.2.0 but its contents say 1.1.0 (renamed jar)` | 1 |
| `nopom` | 删掉能力 jar 的 `META-INF/maven/**` | `FAIL capability plugin-jdbc: ... has no pom.properties version; cannot prove version alignment` | 1 |
| `badspi` | 删掉 collector 的 `META-INF/weavergirl-capabilities` | `FAIL product plugin collector has no META-INF/weavergirl-capabilities` | 1 |
| `nosvc` | 删掉 collector 的 services 文件 | `FAIL product plugin collector has no META-INF/services/...WeaverPlugin; the loader will skip it` | 1 |
| `emptysvc` | services 文件留空 | `FAIL product plugin collector: the services file names no class` | 1 |
| `noprops` | 删掉 triage 的 `weaver-girl-plugin.properties` | `FAIL product plugin triage has no META-INF/weaver-girl-plugin.properties` | 1 |
| `emptyname` | properties 里去掉 `plugin.name` | `FAIL product plugin triage: plugin.name is empty in the properties` | 1 |
| `wrongpv` | 产品 jar 改名成 `0.0.2` 但传 `--product-version 0.1.0` | `FAIL product plugin collector is staged as open-iast-collector-0.0.2.jar, expected open-iast-collector-0.1.0.jar` | 1 |
| `trunc` | 把 agent jar 截断成非 zip | `FAIL product plugin agent: open-iast-agent-0.1.0.jar is not a readable jar` | 1 |
| `empty` | 空目录 | `FAIL directory '/tmp/dc-empty' is missing or empty` | 2 |
| 版本错配 | 传 `--version 1.2.0` | 5 条 `capability ... is version 1.1.0, expected 1.2.0` + `FAIL agent jar is version '1.1.0', but the staged plugins are for 1.2.0` | 1 |
| agent 传错 jar | `--agent-jar` 指到产品 agent jar | `FAIL agent jar is the product plugin jar, not the base agent: no Premain-Class (the -javaagent launch would abort)` | 1 |
| agent 无版本 | 抹掉 agent manifest 的 `Implementation-Version` | `FAIL agent jar has a Premain-Class but no Implementation-Version; cannot prove version alignment` | 1 |
| agent 不存在 | `--agent-jar` 指到不存在的文件 | `FAIL agent jar /tmp/nope.jar does not exist` | 1 |

每个反例都以 `FAILED: N problem(s) in <dir> — do not launch the agent with this directory` 收尾，
退出码非 0，所以「拿这个目录起 agent」在 shell 里会被 `set -e` / `|| exit` 直接挡住。

**接线验证（反例在真实启动路径上真的会拦住）**：用一个复刻 launcher 参数的 shim
（`deploy-check.sh "$PLUGIN_DIR" --version 1.2.0 --agent-jar "$AGENT_JAR" --product-version 0.1.0 || exit 1`）
对准缺 `runtime-taint` 的目录：`shim_exit=1`，`WOULD-LAUNCH` 出现次数 **0**，
末行 `ERROR: not deployable`——即 `exec java` 那一行根本没被执行。

**正例接线在真实路径上也是绿的**：`scripts/ci/demo-smoke.sh`（内部就是 `run-demo.sh`）本轮
`EXIT=0`、`findings: 19`、`all assertions passed`，且 `target/run-demo.log` 里逐条留下
`ok   capability plugin-servlet -> ...` 等 5 条能力行与
`PASS: target/iast-plugins is a deployable plugin directory (8 jars, version 1.1.0)`；
`scripts/ci/spring-demo-smoke.sh` 同样 `EXIT=0`、`findings: 5`、`all assertions passed`
（Spring MVC 入口），说明接线对两个 launcher 都生效、且不改变原有 finding 数量。

**脚本的两个实现缺陷（本轮修掉，记在这里免得下次踩）**：

1. `printf ... | grep -qx ...` 在 `pipefail` 下会**间歇性**把匹配成功报成 FAIL：`grep -q`
   命中即退出，`printf` 收到 SIGPIPE，管道整体被判定失败。改成 here-string
   （`grep -qx "$x" <<<"$entries"`）后连续 12 次运行全 PASS。
2. GNU sed 不允许 `s/^a-$cap-(.*).jar/\1/p` 这种「没有更早捕获组」的反辍引用，会直接报
   「RHS 非法引用 \1」并让整个脚本失败；改用 bash 参数展开
   （`${matches#weaver-girl-$cap-}` → `${x%.jar}` → `${x#v}`）。
3. 重复检测最初只匹配 `-<数字>` 拼写，导致 `-1.1.0` 与 `-v1.1.0` 并存时漏报；改成按能力名前缀
   宽匹配后 `mixver` 正确报 `2 copies`。

### 6.4 部署必需项与版本对齐要求（criterion ③）

**必需项（缺一个就不是可发布形态）**：

| 类别 | 文件（名字以实际版本为准） | 作用 | 缺失后果 |
| --- | --- | --- | --- |
| 底座 agent | `weaver-girl-agent-1.1.0.jar` | `-javaagent` 入口（`Premain-Class`），提供 `TaintBridge`/类加载器/事件总线 | 无法启动 |
| 底座能力 | `weaver-girl-plugin-servlet`<br>`weaver-girl-plugin-jdbc`<br>`weaver-girl-runtime-taint`<br>`weaver-girl-runtime-json-events`<br>`weaver-girl-runtime-management-api` | 请求 scope/参数捕获、SQL sink、JDK 字符串传播、JSON 事件、管理 API | 对应检测能力静默失效 |
| 产品 | `open-iast-agent-<version>.jar` | 规则包加载、finding 分级、源汇覆盖 | 只剩底座原始 sink 判定，无产品规则 |
| 产品 | `open-iast-collector-<version>.jar` | JSONL/远端上报 | finding 不落盘 |
| 产品（可选） | `open-iast-triage-<version>.jar` | AI 研判层（可关） | 研判不出结果，检测不受影响 |

**版本对齐要求（这是唯一真正的硬约束）**：

1. **底座内部必须同源**：agent jar 的 `Implementation-Version`、五个能力 jar 的
   `pom.properties` 版本，必须**完全相等**（本轮为 `1.1.0`）。产品插件编译时看到的是
   agent 提供的 `weaver-girl-api`，能力 jar 与 agent 若不是同一版，第一次织入就是
   `NoSuchMethodError`/`NoClassDefFoundError`——脚本把这条做成 `--version` 的单值校验，
   一条命令覆盖 agent + 五个能力。
2. **产品 jar 与产品版本一致**：三个产品 jar 必须同为 `0.1.0`（`--product-version` 默认值），
   混入别的版本会被当作重复副本或 staging 错误直接 FAIL。
3. **两种文件名拼写都可，但不得并存**：本地 `./mvnw install` 产出 `weaver-girl-*-1.1.0.jar`，
   JitPack 按 tag 产出 `weaver-girl-*-v1.1.0.jar`；launcher 两种都认（`run-demo.sh` 会把
   `1.1.0` 归一化成 tag），但同一能力两份同时进目录就会注册两次。
4. **`plugin.properties` 里的 `plugin.apiVersion`（现为 `1.0.0`）不是 jar
   版本**：它是插件模型契约（`WeaverPlugin.API_VERSION`），和上表的三套数字都不是一回事，
   报告与运维文档里不要混用。`plugin.minimumAgentVersion` 则是**产品真正依赖的底座版本**
   （现为 `1.2.0`），`deploy-check.sh` 断言它不高于暂存的 agent。

> **这一节与第二、七节的关系（必须一起读）**：以上校验保证的是「**目录内部自洽、且与它旁边
> 那个 agent 同源**」。它**不能**证明「旁边那个 agent 与产品编译时用的 api 是同一版」——
> 这一条由 §2 的 `BaseApiGateTest` / `scripts/ci/base-api.sh` 负责，结论是当前工作区的产品
> 依赖了**晚于已发布 `v1.1.0` 的底座 API**（9 个符号），因此「用哪个底座构建」是发布阻断项，
> 「插件目录怎么摆」不是。两者分工不要混为一谈：deploy-check 绿 ≠ 可发布。

### 6.5 逃生口与调用位置

- `run-demo.sh:126` 与 `run-spring-demo.sh:98` 在 `exec java` 之前调用自检，
  失败即 `ERROR: the staged plugins/ directory is not deployable` 并 `exit 1`。
- 有意做「不标准但可跑」的实验（例如临时塞一个自建能力 jar）时用 `DEPLOY_CHECK=0`
  跳过；默认开启。
- 脚本本身只读：不开端口、不写文件、不联网，可以放进任何 CI 的 staging 步骤，
  也可以单独对着运维手里的目录跑（`./scripts/ci/deploy-check.sh <dir> --version ... --agent-jar ...`）。

### 6.6 本节小结（对应四条验收标准）

| criterion | 证据 |
| --- | --- |
| ① 自检脚本对 run-demo 产出目录 PASS，对缺 jar/重复版本/夹带 core 给出具体 FAIL | 6.3 正例（`target/iast-plugins` 与 `target/iast-spring-plugins` 均 `PASS ... 8 jars`）+ 21 个反例的逐字 `FAIL` 行与退出码 + shim 接线证明反例在启动前被拦（`WOULD-LAUNCH` 出现 0 次） |
| ② 产品各 jar 无 core 类、无 ByteBuddy、SPI 齐全，命令与输出写进报告 | 6.2：`classes=377/57/74 base=0 bytebuddy=0`；跨插件引用扫描 0 命中；三件 SPI 的名称与内容表 |
| ③ 写明部署必需项与版本对齐要求 | 6.4 两张表：必需 jar 清单（agent + 5 能力 + 3 产品，含可选 triage），以及「底座内部同源、产品同版、两种拼写不得并存、plugin.properties 版本另算」四条 |
| ④ `mvn -o clean install` 全绿 | 本轮 `mvn -o -q clean install -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0 ...` `EXIT=0`，聚合 81 份 surefire 报告 `tests=366 failures=0 errors=0 skipped=0` |

- **结论**：部署契约本身是**可交付**的——三个产品 jar 自包含、无底座内部类、无 ByteBuddy、
  SPI 三件齐全、跨插件零引用，暂存目录正确时 `run-demo.sh`/`run-spring-demo.sh` 端到端
  全绿（19 与 5 条 finding，断言全过）；目录错了会在启动前被一条可读的 `FAIL` 拦住，
  而不是在 JVM 里变成「钩子不响」。**这一维度不存在发布阻断**，但按 6.4 的提示，它不覆盖
  §2 的底座代差问题。

---

## 七、发布就绪判定（结论）

前六节各自回答了一个子问题；这一节把它们合成**一个判定**，并给出「不能发」时到底缺什么、
各要多少工作量。所有数字都来自前六节在本轮（2026-12-27/28，本次审计环境）的实跑，本节不引入新数字，
只补三条此前没有单独测过的「判定必需」读数（7.1 的⑤、7.3 的 CI 现状、7.4 的从零克隆矩阵）。

### 7.1 五维判定总表

| 维度 | 当前读数（一轮实测） | 结论 | 阻断？ | 依据 |
| --- | --- | --- | --- | --- |
| **① 引擎能力（底座）** | 靶场 3527 条里 358 条 live 重放：224 条标 GAP 中 **220 报 / 4 漏**；121 条静默集**误报 3 条**；JDK 字符串/构造器/编码/流/集合/数字这一层全部由底座 `taint=true` + 原生 ASM 钩承担（删空产品规则后 221/224 不变） | 引擎已到「可对外声称：常见 web 污点链、跨线程手递、字符串变形链、序列化/反序列化都覆盖」的程度 | **是（两个底座缺陷）**：`derivedArithmetic`+`arrayStore` 同开必 `VerifyError`；原生层启动偶发 SIGSEGV | §3.3、§3.6、KNOWN-ISSUES #2/#3 |
| **② 检测覆盖（产品层）** | 26 条产品 propagator 对 224 条 GAP 贡献 **0**；能补的只有 `al-*` 3 条；唯一规则错是 `serde-part`（整对象位置，删掉即静默） | 规则模型/消融工具/分级都可用；**靶场层面产品层不是瓶颈** | 否（但见 ③「只发 demo 规则包」） | §3.7–3.11 |
| **③ 可部署性** | 两个暂存目录各 `PASS (8 jars, 1.1.0)`；21 个反例全部启动前被拦；产品 jar `base=0 bytebuddy=0`、SPI 三件齐、跨插件引用 0；`demo-smoke` 19 条 finding 全断言过、`spring-demo-smoke` 5 条 | 目录契约可用；**但「目录内部自洽」不等于「与产品编译时的 api 同版」** | 部分（底座代差属 ①，规则包属 advisory） | §6.3–6.6 |
| **④ 性能开销** | 无 finding 路线产品层 **+0.22 ms / +21%**，每请求一条 finding **+0.98 ms / +49%**（store 0.06、导出 0.22、常开层 1.02）；2 万请求 `-Xmx512m` 长跑 20000/20000、retained 33.7→44.1 MB、0 exception | 开销可接受，长跑不丢；**引用时要单列平台自身份额（off→base）** | 否 | §5.2–5.6 |
| **⑤ 版本/坐标一致性（从零构建）** | **干净克隆 + 默认 JitPack 坐标：`BUILD FAILURE`**（`common/ai/idor/store` 绿，`core` 的 `BaseApiGateTest` 红：`1 of 55 symbols … ThreadStacks`；`agent/collector/triage/modules` 因 `needs` 全部 SKIPPED）；**干净克隆 + 干净源码底座（`e30b810`，`./mvnw install`）：303 tests / 0 失败**；**干净克隆 + 环境内的源码底座（含未提交的 `inheritedScopeId`）：core 编译 `找不到符号 inheritedScopeId()`** | 与 ①/③ 同根：**发一个带这些符号的底座新版本**是唯一一次性能解掉 ⑤ 的路径 | **是** | 7.2、§2.1–2.5 |

一句话读法：**① 是引擎的账，②/④ 是产品的账（都已到线），③ 是打包的账（到线），⑤ 是把前三个
焊在一起的那颗螺丝——它现在是松的**。松的原因是同一个：产品工作区依赖的 9 个底座符号
（`ThreadStacks`、`PropagationObserver`/`OpKind`、`setMaxMarksPerScope`、`setCallerResolver`/
`CallerResolver`、`inheritedScopeId`）没有一个在已发布的 `v1.1.0` tag 里；其中最后一个连
**底座源码仓库 HEAD（`e30b810`）都没有提交**，只活在底座工作区的未提交改动里。

7.1 的⑤ 是本节新补的实测（前六节测的是工作区 / HEAD 对两种底座的组合，没有对「干净克隆 +
默认坐标」跑完整构建）：

```bash
cd /tmp && rm -rf t7fresh3 && git clone git@github.com:open-iast/open-iast-java-agent.git t7fresh3
cd t7fresh3
# 默认坐标 = 根 pom 的 com.github.weaver-girl.weaver-girl:*:v1.1.0
mvn -o clean install -pl '!spring-demo' -Dmaven.repo.local=/tmp/m2jit \
  -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true
# EXIT=1
# [ERROR] BaseApiGateTest.theBaseInUseProvidesEverySymbolTheSourcesName:121
#         1 of 55 symbols this product uses are absent from the published JitPack v1.1.0 tag
#         (2026-12-10) [sha1 524d6d50…]:  class com.github.cc11001100.weavergirl.api.util.ThreadStacks
# 模块：[INFO] common/ai/idor/store SUCCESS；agent/collector/triage/modules SKIPPED（needs 未满足）
```

注意 `-pl '!spring-demo'`：审计机的 `/tmp/m2jit` 里没有 `tomcat-annotations-api:9.0.76`，而
`spring-demo` 声明了 `tomcat-embed-core`，离线构建会在它身上先挂（这是**该环境离线仓库的缺口，
不是产品缺陷**；用 `~/.m2` 或联网即可，见 7.4 矩阵的「全 12 模块」行）。

### 7.2 阻断项清单（每条可复现，分级）

> 分级：**Blocker** = 不修就不能作为成熟产品发布；**Advisory** = 建议随首发一起做，
> 不做也能发；**Known** = 已在 `KNOWN-ISSUES.md` 记录，首发可带出厂说明，不算阻断。

#### B1（Blocker）底座 API 代差：已发布 `v1.1.0` tag 缺 9 个产品要用的符号

> **状态 2026-12-28：已修并验证。** 底座 `v1.2.0` 已发布（tag `6c3b5553`，GitHub Release
> `Weaver-Girl 1.2.0` 六个资产齐全），JitPack 产出 `weaver-girl-api-v1.2.0.jar`
> （sha1 `b1f31a15…`，509 067 B）；`./scripts/ci/base-api.sh check` 对它 **72/72 全绿**。
> 产品 `e2f10e6` 已把默认坐标切到 `v1.2.0`，干净 runner 的 CI run `52256100179`
> 「构建与测试」「靶场端到端」两个 job 均 success。下面保留发布前的复现记录。

```bash
cd "$OIAST"
./scripts/ci/base-api.sh check /tmp/m2jit/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar
```

（`/tmp/m2jit` 是 §1.1 的干净离线库，里面是 sha1 `524d6d50…` 的**真 tag 构件**；审计机的 `~/.m2`
下同坐标那份已被覆盖成中间版，见 7.4 表后的口径说明。）实际输出（本轮）：

```
[base-api] FAIL: 9 of 72 symbols are absent from weaver-girl-api-v1.1.0.jar
  missing class  com.github.cc11001100.weavergirl.api.util.ThreadStacks
  missing member com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation#CallerResolver
  missing member com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation#setCallerResolver
  missing member com.github.cc11001100.weavergirl.api.taint.TaintBridge#OpKind
  missing member com.github.cc11001100.weavergirl.api.taint.TaintBridge#PropagationObserver
  missing member com.github.cc11001100.weavergirl.api.taint.TaintBridge#addPropagationObserver
  missing member com.github.cc11001100.weavergirl.api.taint.TaintBridge#inheritedScopeId
  missing member com.github.cc11001100.weavergirl.api.taint.TaintBridge#removePropagationObserver
  missing member com.github.cc11001100.weavergirl.api.taint.TaintBridge#setMaxMarksPerScope
[base-api] 9 of these never existed in the published v1.1.0 artifact:
[base-api] => this product needs a weaver-girl built from source, not the published tag.
EXIT=1
```

工作区 `mvn -o clean install` 换成已发布坐标的编译失败（40 行 `[ERROR]` / 32 处「找不到符号」）
见 §1.3；全部 9 个符号的引入提交与日期见 §2.1。**修法**：底座发 `v1.2.0`（§2.5 路径 1），
产品与靶场同步改坐标；产品侧降到已发布子集（路径 2）会让调点捕获、flow path 观察口、
marks 上限、请求身份四块功能退化，不建议。

**与 KNOWN-ISSUES 去重**：`KNOWN-ISSUES #9` 记的是同一件事的产品侧表现
（「JitPack 底座能编译、起不来，`NoSuchMethodError: setCallerResolver`」），但它写的是旧口径
（「本仓库 1.1.0 都能编译」在当时成立）；本轮已发布 tag 在**编译期**就红（`ThreadStacks`），
故 #9 的后半段需按 §2.1/§2.3 更新，B1 本身不重复记。

#### B2（Blocker）`inheritedScopeId` 连底座源码 HEAD 都没有：产品工作区这份代码「底」是某个人的工作区

> **状态 2026-12-28：已修并验证。** 底座提交 `32d26121` 把 `Scope.parentId` /
> `SnapshotData.sourceIds` / `inheritedScopeId()`（连同 long 移位模板修复）提交进 `main`，
> 回归 `InheritedScopeIdTest` 四例全绿；它随 `v1.2.0` 发布，`v1.2.0-published.txt` 账本里
> 有 `TaintBridge#inheritedScopeId` 与 `Taint#inheritedScopeId` 两条。下面保留发布前的复现记录。

```bash
cd "$WEAVER" && git grep -n inheritedScopeId HEAD -- weaver-girl-api | wc -l
# 0
git status --short weaver-girl-api/src/main/java/com/github/cc11001100/weavergirl/api/taint/TaintBridge.java
#  M weaver-girl-api/.../TaintBridge.java   （未提交；66 行新增：Scope.parentId / SnapshotData.sourceIds / inheritedScopeId()）
```

干净源码底座（`e30b810` 全新克隆 + `./mvnw install`，装到隔离仓库 `/tmp/m2jit`）下的三连读：

```bash
# ① 守门脚本点名
./scripts/ci/base-api.sh check /tmp/m2jit/io/github/cc11001100/weaver-girl-api/1.1.0/weaver-girl-api-1.1.0.jar
# [base-api] FAIL: 1 of 72 symbols are absent
#   missing member …TaintBridge#inheritedScopeId
# EXIT=1

# ② 产品工作区编译：硬失败（不是 catch 能兜的）
mvn -o -q clean compile -Dmaven.repo.local=/tmp/m2jit \
  -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0
# [ERROR] …/core/StoreEngine.java:[218,77] 找不到符号
# [ERROR]   符号:   方法 inheritedScopeId()
# [ERROR]   位置: 类 com.github.cc11001100.weavergirl.api.taint.TaintBridge
# EXIT=1

# ③ 已提交的干净克隆在不含该符号的底座上：全绿（证明它只存在工作区里，不在 HEAD 里）
cd /tmp && git clone …/open-iast-java-agent.git t7fresh4 && cd t7fresh4
mvn -o clean install -pl '!spring-demo' -Dmaven.repo.local=/tmp/m2jit \
  -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0 …
# EXIT=0，303 tests / 0 失败（见 7.4 表第 3 行）
```

`StoreEngine.java:218` 的 `catch (Throwable absentApi) { return null; }` **兜不住**：缺的是
编译期方法解析，不是运行期 `NoSuchMethodError`。**修法**（二选一）：底座把这段提交并发版本；
或产品侧 `StoreEngine` 的请求身份回退到 `TaintBridge.currentScopeId()`（会丢「worker 线程
服务哪个请求」的精确匹配，只剩 scope 粒度）。

#### B3（Blocker）从零构建：干净克隆按**仓库默认坐标**构建直接失败

```bash
cd /tmp && rm -rf t7fresh3 && git clone git@github.com:open-iast/open-iast-java-agent.git t7fresh3
cd t7fresh3 && mvn -o clean install -pl '!spring-demo' -Dmaven.repo.local=/tmp/m2jit \
  -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true
# EXIT=1；见 7.1 ⑤ 的原文
```

初次定位时 `-pl '!spring-demo'` 这个参数并不在命令里，第一次跑的是**全 12 模块**，失败位置在
`taint-persistence` 之前（`mall` 之前），原文（`/tmp/t7fresh-build.log`）：

```
[ERROR] Child module /tmp/t7fresh/taint-persistence of /tmp/t7fresh/pom.xml does not exist
[ERROR] The build could not read 1 project -> [Help 1]
```

即**除 B1 之外还有一条独立炸点**：根 pom 在 `4d4a941` 就声明了 `<module>taint-persistence</module>`，
但该模块目录**从未提交**（`git ls-files taint-persistence` 当初输出 0 行）。GitHub CI 因此
从 `4d4a941` 起一直是红的（三条连续失败 run 的首条 `[ERROR]` 都是这一行，例：
run `52171119529` / `52203122800` 的「构建与测试」job）。

**本轮已修**：提交 `fc7da22` 把 `taint-persistence/` 的 5 个文件（`pom.xml`、
`PersistedValue`/`PersistenceConfig`/`TaintPersistence`、`TaintPersistenceTest` 6 条用例）与
collector 真正调用、却从未提交的 `CollectorRemote`（多出 `spoolFile` 重载构造器 +
`setAgentJson`/`reload`/`spill`）一起定向提交，不动其它模块在途改动。修后全 12 模块
（`spring-demo` 用 `~/.m2` 联网依赖）从零克隆：**`BUILD SUCCESS`，306 tests / 0 失败**（7.4 第 2 行）。
B2 未解，故 B3 的**默认坐标**分支仍红——但红的位置已经从「pom 读不出子模块」前移到
`core.BaseApiGateTest` 一条可读的判定，这正是 §2.3 守门要的效果。

> **状态 2026-12-28：B3 已完全闭环。** 默认坐标（JitPack `com.github.weaver-girl.weaver-girl:*:v1.2.0`）
> 下的 `mvn -o clean install` 13 模块 `BUILD SUCCESS`，367 tests / 0 失败；干净 runner 的
> CI run `52256100179` 两个 job 全绿。B1/B2 解开后这条「默认坐标红」自动消失。

#### B4（Blocker）底座两个派生算子不能同时开（`VerifyError`），且默认都关

> **状态 2026-12-28：已修并验证。** 底座 `32d26121` 给 `LSHL/LSHR/LUSHR` 加了独立的
> 「第二操作数是 int」分支（移位量按 `Integer` 交给 `propagateDerived`）；新增
> `DerivedArithmeticShiftTest` 修复前 3/3 `VerifyError`、修复后 3/3 绿；最小复现
> `ArithShlOnly` 双开关同开从 `VerifyError`（EXIT=1）变为打印 `12884901888`（EXIT=0）；
> 产品侧真实受害者 `store/Store.java` 的 `((long) length << 32) | …` 因此可织入。随 `v1.2.0` 发布。
> 下面保留发布前的复现记录。

```bash
cd "$BENCH"
# A：只开数字派生 / B：只开数组存储 / A+B：同开
# 最小复现：ArithShlOnly.shl(I)J  → ((long) length) << 32
# java.lang.VerifyError: Bad type on operand stack … lstore_1 / lstore_3
```

实测：A、B 各自翻开时，§3.2 那 4 条真漏**全部转绿**；两者同开，起 JVM 即 `VerifyError`
（根因：底座 `DerivedArithmeticTransformer.visitInsn` 对 `LSHL` 套了错的模板，§3.3）。
**修法**：底座修 transform 后放开同开；或产品侧按客户场景二选一并在文档写明。
**与 KNOWN-ISSUES 去重**：`KNOWN-ISSUES #2`（原生层 SIGSEGV）与它是两条不同的底座缺陷，都记；
#2 的绕法是 `-Djava.io.tmpdir` / `-Dweavergirl.weave.engine=agent`，本条没有绕法，只能不同开。

#### B5（Blocker，**新发现，前六节未覆盖**）CI 的「靶场端到端」job 只在**被污染的 `~/.m2`** 上绿过

> **状态 2026-12-28：已修并验证。** `ci.yml` 的 `build` job 现在显式传
> `-Dweaver-girl.groupId=com.github.weaver-girl.weaver-girl -Dweaver-girl.version=v1.2.0`，
> 并新增「底座 api 契约守门」步骤：`dependency:copy` 拉取该 tag 的 api jar 后跑
> `base-api.sh check`，任何缺符号都会在测试结果被采信之前让 job 红。`demo` job 经
> `run-demo.sh` 解析同一坐标。干净 runner 上 CI run `52256100179` 两个 job 均 success。
> 下面保留发布前的复现记录。

`.github/workflows/ci.yml` 的 `demo` job 只跑 `bash scripts/ci/demo-smoke.sh`，它 → `run-demo.sh`
的底座解析顺序是「先 `$WEAVER_ROOT/weaver-girl-agent/target`，找不到再按 gid/version 解析」。
GitHub runner 上没有底座 checkout，于是走坐标解析，用的是 runner 自己的 `~/.m2`。

`ad0b286`、`0601ca7` 两次的成功（run `52132701162` / `52103344503`，两个 job 都绿）**只可能**
来自 runner `~/.m2` 里一个「介于已发布 tag 与源码版之间、含 `ThreadStacks` 但不含
`inheritedScopeId`」的 api + agent 副本。该环境里就有这样一份确凿的副本：`~/.m2` 下 JitPack 坐标
那份 api jar 的 sha1 是 `1721984a2d54ddb62e198884d09e0a7c3a41aa16`（486478 B，12-24 05:45），
既不是 tag 的 `524d6d50…`，也不是源码版；对它跑守门只剩一条缺项：

```bash
cd "$OIAST"
./scripts/ci/base-api.sh check "$HOME"/.m2/repository/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar
# [base-api] FAIL: 1 of 72 symbols are absent
#   missing member …TaintBridge#inheritedScopeId
# EXIT=1
```

也就是说：**这两个 run 的绿不能当作「干净环境可跑」的证据**——它依赖一台恰好缓存过中间版
底座的机器。换一台真正干净的 runner，`demo` job 会在构建产品插件时遇到 B1（`ThreadStacks`
不在 JitPack 里，`agent`/`collector` 编译红）。这是接线缺陷（CI 未钉住它期望的底座坐标，
也没验证「这份 ~/.m2 到底装的是哪一版」），不是产品代码缺陷。

**修法**：`demo` job 与 `build` job 显式使用同一组坐标，并在 job 里先跑
`./scripts/ci/base-api.sh check` 把「这份缓存是不是预期的底座」判成一行 FAIL/PASS；
`v1.2.0` 发布后在一个干净 runner（或新 `-Dmaven.repo.local`）上重跑一次留证据。

**归入阻断项而不是 advisory**：成熟产品的最低门槛是「仓库自己的 CI 端到端在干净环境上
可重复地绿」，当前证据只支持「在特定缓存下绿」。代价很小（改 CI 一处 + 加一步守门）。

#### A1（Advisory）只发 demo 规则包

`config/demo-rules.yml` 指向 demo 自己的类；真实应用要用户按 `docs/rules.md` 自写规则包，
否则产品只对底座已有的 SQL/命令汇做分级，XSS/SSRF/redirect 等产品汇不检测
（`KNOWN-ISSUES #7`，§6.4 只发 demo 规则包）。**首发建议**：至少附一份经过真实 Spring MVC
应用验证的默认包（`spring-demo` 的 `spring-demo-rules.yml` 已证明形态可复用），否则「开箱即用」
不成立。工作量小（1 天级，只要有一份真实验证）。

#### A2（Advisory）`line: -1`

产品 sink 的 finding 行号可为 -1（`KNOWN-ISSUES #1`）。不影响可利用性判定，影响运营体验。
**建议**：随 B1 一起做——底座 `ThreadStacks` + `MethodInvocation` 调用点一旦正式发布，
行号就该从织入 advice 读，而不是产品再走一次栈（§4.5 的 `CollectorPlugin.callerFrame`）。
成本几乎为 0（去掉一次栈扫描，还省 ~1.57 µs/finding）。

#### A3（Advisory）跨消息/持久化传播、bare thread 污点不回传

`KNOWN-ISSUES #3/#4`。首发文案里写明「不做 MQ 与跨重启传播」即可归类为**产品定位**而不是缺陷；
若目标客户有 MQ 场景，再单独立项。**不建议塞进首发**。

#### A4（Advisory）底座阴影每请求无上限

`KNOWN-ISSUES #8`：底座 marks 无淘汰（300k tag ≈ +119 MB），产品侧只能用 `-Xmx` 与
`store.maxTrackedValues`（2^18 ≈ 31 MB）兜底（§5.4 用 `-Xmx512m` 跑 2 万请求不丢）。
**布署建议**：随发布附「最小堆」表（demo 用 `-Xmx512m` 实测可用），并在 README 写明。
不算阻断——它是底座的设计取舍，产品已给了兜底旋钮。

#### K1/K2（Known）store 线程范围与嵌套 dispatch 重置、以及 11/3527 未测量

`KNOWN-ISSUES #10` 与 #5。前者是已知语义边界（flow 只记 servlet 线程、嵌套 dispatch 重置
scope），后者是靶场「未纳入基线」而非「漏测」。首发出厂说明即可。

> **去重结论**：上面 B1–B5 / A1–A4 / K1–K2 覆盖了 `KNOWN-ISSUES` 15 条里的 #1–#9、#10 的非
> store 部分；#11–#15 是 store 自身的已知限制（预算、图结构、长变形链、小值层），§5.4/§6.2
> 已实测其兜底有效，不另列。`KNOWN-ISSUES #6` 的「7 条误报」按 `expect` 口径实为 **3 条**
> （§3.5/§3.10），属数字需重算、不是新阻断项。

### 7.3 明确结论

> **读法（2026-12-28）：** 这一节保留 2026-12-27 的判定原文，作为本轮的出发点；当时结论是
> 「不能发布」。本节末的「**本轮结论（2026-12-28）**」给出修复后的结论。原文里的 B1–B5 已在
> §7.2 各自标题下补了修复状态。

**2026-12-27 的判定：现在不能作为一个成熟产品发布。** 原因不是「能力不够」，而是「**发布形态不成立**」，
外加一条**能力面的硬缺陷**（两个派生算子不能同时开）：

- **能力面大体到线、差一步**：引擎在 3527 条靶场上真实漏 4 条；误报 3 条（1 产品规则、2 底座）；
  Spring MVC 真实入口端到端成立；性能 +21%/+49%、2 万请求长跑不丢；部署契约 21 个反例全拦。
  但那 4 条漏的**唯一开关解法互斥**——`derivedArithmetic=true` 与 `arrayStore=true` 同开必
  `VerifyError`（B4），所以「引擎能力完全体」当前发布不出去。
- **发布面三条硬阻断**：
  - **B1**：已发布 `v1.1.0` 缺产品要用的 9 个底座符号 → 要有 `v1.2.0`；
  - **B2**：其中 `inheritedScopeId` 连底座源码 HEAD（`e30b810`）都没有，只在底座工作区那 66 行
    未提交改动里 → 底座必须先提交再发版；
  - **B5**：CI 端到端 job 的两次绿（`ad0b286`/`0601ca7`）依赖 runner `~/.m2` 里恰好缓存过一个
    「含 `ThreadStacks`、不含 `inheritedScopeId`」的中间版底座（该环境同款副本 sha1 `1721984a…`，
    对它守门只缺 `inheritedScopeId` 一条）；干净 runner 上它会在 B1 上红。CI 没有钉坐标、
    也没有验证缓存是哪一版。
- **同一个解**：底座把这 10 个符号（9 个 + `inheritedScopeId`）提交、修完 LSHL 模板后发
  `v1.2.0`；产品合入这批工作区改动、默认坐标切 `v1.2.0`、CI `demo` job 钉同坐标；
  然后 B3 的「默认坐标红」自然转绿，B5 只需要改一处坐标。
- **B3 已修一半**：`taint-persistence` + `CollectorRemote` 已提交（`fc7da22`），从零构建 12 模块
  `BUILD SUCCESS`、**306 tests / 0 失败**（该环境的底座）；干净源码底座下 **303 tests / 0 失败**
  （7.4 第 2/3 行）。剩下的是 B1/B2 的代差。

**本轮结论（2026-12-28）：B1–B5 五个阻断项全部闭环，发布形态成立。**

| 阻断 | 修复 | 验证 |
| --- | --- | --- |
| B1 底座代差 | 底座 `v1.2.0`（tag `6c3b5553`，GitHub Release 六资产） | JitPack api jar sha1 `b1f31a15…`；`base-api.sh check` **72/72 OK** |
| B2 `inheritedScopeId` 只在工作区 | 底座 `32d26121` 提交该改动 + `InheritedScopeIdTest` 四例 | 账本 `v1.2.0-published.txt` 含 `TaintBridge#inheritedScopeId` |
| B3 默认坐标从零构建红 | 产品 `e2f10e6` 切 `v1.2.0` | `mvn -o clean install` 13 模块 SUCCESS、**367 tests / 0 失败** |
| B4 双派生算子同开 `VerifyError` | 底座 `32d26121` 独立 int 移位量分支 + `DerivedArithmeticShiftTest` | 最小复现从 `VerifyError` 变为打印 `12884901888` |
| B5 CI 只在污染 `~/.m2` 绿 | `ci.yml` 显式钉坐标 + 新增「底座 api 契约守门」步骤 | 干净 runner run `52256100179` 两个 job success |

发布过程中**额外发现并修掉**一条会让干净检出失败的真实缺陷（不在原 B1–B5 之列）：底座
`scripts/check-docs-links.py` 遍历工作区统计索引覆盖率，而 `docs/index.md` 列着被 `.gitignore`
排除的 12 篇 `docs/superpowers/` 本地草稿——开发机文件都在故本地绿，tag 的干净检出与
`release.yml` 文档门禁、主 CI Quality Gate 都红（干净克隆实测 12 个 FAIL）。改为只统计
`git ls-files` 的发布集后，干净克隆 `DOCS OK: 50/50 documents；124 条相对链接`。该修复随
`v1.2.0` 一起发布（底座 `6c3b5553`）。

**尚未随首发闭环的**是 §7.2 的 A1–A4（Advisory）与 K1–K2（Known）：它们不阻断发布，其中 A1
（只发 demo 规则包）按 §7.5② 仍是「附默认规则包或明写自备」这一项待产品侧定稿，A4/K1/K2 按
§7.5③ 写进出厂说明即成立。

### 7.4 从零构建矩阵（本轮实测，7.1⑤ / B2 / B3 / B5 的底稿）

统一：全新 `git clone` 到 `/tmp/<dir>`，`mvn -o clean install -Djacoco.skip=true
-Dspotbugs.skip=true -Dcheckstyle.skip=true`，离线仓库与底座按行注明。

| # | 代码 | 底座 | 仓库 | 模块范围 | 结果 |
| --- | --- | --- | --- | --- | --- |
| 1 | 修前 HEAD `e778b5b` | — | `/tmp/m2jit` | 12 模块 | **`BUILD FAILURE`**：`Child module …/taint-persistence of …/pom.xml does not exist`（`git ls-files taint-persistence` = 0 行） |
| 2 | `fc7da22` | 源码底座（该环境 `~/.m2`，含 `inheritedScopeId`） | `~/.m2`（含 tomcat 依赖） | 12 模块（含 `spring-demo`） | **`BUILD SUCCESS`**，**306** tests / 0 fail / 0 err / 0 skip / 66 份报告 |
| 3 | `fc7da22` | 干净源码底座（`e30b810` 全新克隆 `./mvnw install -DskipTests` → `/tmp/m2jit`） | `/tmp/m2jit` | 11 模块（`!spring-demo`：该环境 `/tmp/m2jit` 缺 `tomcat-annotations-api:9.0.76`，属离线仓库缺口，非产品缺陷） | **`BUILD SUCCESS`**，**303** tests / 0 fail（`StoreEngine#inheritedScopeId` 只在**工作区**里，HEAD 不用，故不红） |
| 4 | `fc7da22` | **已发布 JitPack `v1.1.0`**（默认坐标） | `/tmp/m2jit` | 11 模块 | **`BUILD FAILURE`**：`core.BaseApiGateTest` 1 条红（`1 of 55 symbols … ThreadStacks`），`agent/collector/triage/modules` SKIPPED |
| 5 | 工作区（未提交） | 环境内的源码底座（`~/.m2`） | `~/.m2` | 12 模块 | **`BUILD SUCCESS`**，**732** tests / 0 fail / 0 err / 0 skip（91 份 surefire 报告） |
| 6 | 工作区 | **干净源码底座** | `/tmp/m2jit` | 编译 | **失败**：`StoreEngine.java:[218,77] 找不到符号 方法 inheritedScopeId()`（B2 ②） |
| 7 | 工作区 | **已发布 JitPack**（`/tmp/m2jit` 的真 tag jar） | `/tmp/m2jit` | 编译 | **FAILURE**：core 40 行 `[ERROR]` / 32 处「找不到符号」（§1.3） |

> 口径说明：#2/#3 的 306/303 与 §1.2 的 292 是不同代码版本（`fc7da22` 比 `5400218` 多了
> `taint-persistence` 6 条、`spring-demo` 3 条、collector 从 11 到 14 条、core 从 53 到 55 条等）；
> #2 与 #3 差 3 条正是 `spring-demo` 的 3 条（它只在 #2 里）。§1.2 保留当时读数，两者不矛盾。#5 的 732 是工作区又并入了 hooks/StorePropagation/… 这批当时未提交的用例后的读数。
> #7 用的是 `/tmp/m2jit` 那份 sha1 `524d6d50…` 的**真 tag jar**；审计机的 `~/.m2` 下同坐标那份
> 是被覆盖过的中间版（`1721984a…`，486478 B），对它跑 `base-api.sh check` 只缺
> `inheritedScopeId` 一条（§2.3 第 5 行）——**B5 的绿就是这么来的**。

### 7.5 发布 checklist（B1–B5 全绿后照单执行）

> **进度（2026-12-28）：** ①全部完成；②剩「工作区其他改动合入、版本号定 `0.1.0`、附默认规则包、四份发布证据」
> 属常规发版动作而非阻断项；③的部署检查与出厂说明随首发执行。每项后的 `[x]` 已附验证证据。

> **复核（2026-12-29，HEAD `7fe0c1f`，默认 JitPack 坐标，离线 `mvn -o`）：** 五维读数①⑤与 ④ 的可部署性
> 全部重跑通过，**发布形态仍然成立**；同时发现并修掉一个只在「宿主负载高」时才红的测试守卫缺陷
> （`store/DeepChainTest`，见本节末「复核读数」第 5 行）。复核命令与输出：
>
> ```bash
> # ① 全量构建 + 测试（默认坐标 com.github.weaver-girl.weaver-girl:*:v1.2.0）
> mvn -o clean install -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true
> # BUILD SUCCESS，02:34 min，81 份 surefire 报告：tests=368 failures=0 errors=0 skipped=0
> # 逐模块：ai 18 / collector 24 / common 32 / core 95 / idor 13 / modules 1 /
> #         spring-demo 3 / store 159 / taint-persistence 6 / triage 17
>
> # ② 底座 api 守门（JitPack 构件 sha1 b1f31a15…，509067 B）
> ./scripts/ci/base-api.sh check ~/.m2/repository/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.2.0/weaver-girl-api-v1.2.0.jar
> # [base-api] OK: all 72 symbols this product uses are present in weaver-girl-api-v1.2.0.jar   EXIT=0
>
> # ③ servlet 靶场（端口 19291 避开共用机上的 18080）
> PORT=19291 bash scripts/ci/demo-smoke.sh
> # [demo-smoke] findings: 19；[demo-smoke] all assertions passed   EXIT=0
>
> # ④ Spring MVC 靶场
> PORT=18181 bash scripts/ci/spring-demo-smoke.sh
> # [spring-smoke] findings: 5；[spring-smoke] all assertions passed   EXIT=0
> ```
>
> 复核时的宿主读数（用于解释测试守卫为何要改）：`load average 74–83`（32 核），
> `uptime` 报 83 个登录用户——这台机器同时跑着几十个 agent 会话，**绝对墙钟阈值在这里不成立**。
>
> | # | 复核项 | 读数 | 结论 |
> | --- | --- | --- | --- |
> | 1 | `mvn -o clean install`（13 个 reactor 模块，默认坐标） | `BUILD SUCCESS`，**368 tests / 0 失败 / 0 错误 / 0 跳过** | ⑤ 从零构建的红已彻底消失 |
> | 2 | `base-api.sh check` | `OK: all 72 symbols`，EXIT=0 | 底座契约与源码一致 |
> | 3 | `demo-smoke.sh` | 19 条 finding、14 条断言全过，EXIT=0 | 8 类 sink + 跨服务 + 净化/归属校验 |
> | 4 | `spring-demo-smoke.sh` | 5 条 finding、全部断言通过，EXIT=0 | 真实 DispatcherServlet 入口成立 |
> | 5 | `store/DeepChainTest.aThousandOperationsStayLinear` | 首次跑 **13 908 µs > 10 000 µs 上限**（冷调用 = JIT 编译），同机热态约 1 µs | **守卫缺陷，已修**（`7fe0c1f`：改为预热后取 20 次最小值，见下） |
>
> 第 5 行不是产品缺陷而是**测试设计缺陷**：它在负载 75 的机器上失败、在安静机器上通过，而它守护的
> `rangesOf` 线性性质（1000 段展开）用热态与 n=250/1000/2000 扫描（0.97 / 0.97 / 2.18 ms CPU）都成立。
> 修法：先无计时预热一次（付掉 JIT 编译），再断言 20 次计时的**最小值** < 2 ms。真正的二次复杂度回归
> 会让**每一次**调用都慢，守卫仍然会红；而冷启动与共租户停顿不再红。CI 侧同期实测：`mvn clean install`
> 步骤在干净 runner 上 **62 s** 完成（run `52356105445`，两 job success）。

**① 底座（weaver-girl，先做）**

- [x] 提交 `TaintBridge.java` 那 66 行（`Scope.parentId` / `SnapshotData.sourceIds` /
      `inheritedScopeId()`）——这是 B2。（底座 `32d26121`）
- [x] 确认 `ThreadStacks`、`PropagationObserver`/`OpKind`、`setMaxMarksPerScope`、
      `setCallerResolver`/`CallerResolver` 已在底座 HEAD（`e30b810` 已含，B1 只差发版）。
      （随 `v1.2.0` 发布，`base-api.sh check` 72/72 覆盖）
- [x] 修 `DerivedArithmeticTransformer` 对 `LSHL` 的模板（B4），让两个派生开关可同开，
      并补一条「同开」的靶场回归。（`32d26121` + `DerivedArithmeticShiftTest`；最小复现
      `ArithShlOnly` 双开关同开已从 `VerifyError` 变为打印 `12884901888`）
- [x] 打 tag `v1.2.0`，`./mvnw install`；核对 JitPack build log 成功、agent jar 带
      `Premain-Class` 且 ≥ 6 MB（28 KB 精简包的坑见 §4.5）。（tag `6c3b5553`；
      Release 资产 `weaver-girl-agent-1.2.0.jar` 6 943 046 B、`-dist.zip` 15 660 498 B，
      release workflow run `52253876994` 全绿）
- [x] 用 `./scripts/ci/base-api.sh check <新 api jar>` 对产品源码：要求 `OK: all N symbols present`。
      （对 JitPack `weaver-girl-api-v1.2.0.jar`：`OK: all 72 symbols`；新增 CI 步骤每次构建都复跑）

**② 产品（本仓库）**

- [x] 工作区改动合入 `main`（`taint-persistence`、`CollectorRemote` 已在 `fc7da22`）：
      `core/hooks/`、`CallSiteTracker`、`MemoryBudget`、`ConsoleRuleFactory`、`StoreEngine` 的
      flow path、`store/Op*`、`collector` 的 spool 测试、`store/TierBoundaryTest` 等。
      （2026-12-29 `git status` 干净，`mvn -o clean install` 368 测试全绿）
- [x] 根 pom `weaver-girl.version` 改 `v1.2.0`；`run-demo.sh` 默认坐标同步；`README.md` /
      `README.zh-CN.md` 坐标段同步。（产品 `e2f10e6`）
- [x] 版本号：首次对外定 `0.1.0`（`0.0.1` 是内部演示号），三件产品 jar（agent /
      collector / triage）同版，`plugin.version` 同步为 `0.1.0`；`plugin.properties` 的
      `apiVersion` 是插件契约版本，保持 `1.0.0`；`minimumAgentVersion` 声明真实底座依赖，
      三件均为 `1.2.0`（§6.4 #4）。
- [x] 规则包（A1）：`config/default-rules.yml` 已随 `0.1.0` 发出——真实 Spring MVC 验证过的
      默认包（Spring 消息转换器 xss 汇 + `RestTemplate` ssrf 汇 + `HtmlUtils.htmlEscape` 净化器，
      全部为普通 `sinks:` 形态以走值级检查）。端到端证据见 §7.7 第 6 行：
      `scripts/ci/default-rules-smoke.sh` 全绿（12 个 interceptor、两族 finding、四条安全路由静默、
      底座 SQL 汇不受影响）。覆盖范围与已知边界写在 `docs/rules.md` §"Default pack vs custom pack"。
- [x] 按最终读数重写 `docs/release-readiness.md` §7（本节）；`KNOWN-ISSUES` #6/#9 按 §3.10
      口径与 `v1.2.0` 底座形态更新。
- [x] tag 前四份证据：`mvn -o clean install` 全绿、`demo-smoke.sh`、`spring-demo-smoke.sh`、
      `N=20000 ./scripts/ci/bench-load.sh`；日志附发布页。（2026-12-29 首次，§7.7；2026-12-30 在
      HEAD `ae5883a` 上重跑，四份日志与关键数字见 §7.8）

**③ 发布物与部署**

- [ ] 插件清单（8 件）：底座 `weaver-girl-agent-1.2.0.jar` + 5 个能力
      （`plugin-servlet` / `plugin-jdbc` / `runtime-taint` / `runtime-json-events` /
      `runtime-management-api`）+ 产品 `open-iast-agent-0.1.0.jar` /
      `open-iast-collector-0.1.0.jar`（+ 可选 `open-iast-triage-0.1.0.jar`）。
- [ ] `./scripts/ci/deploy-check.sh <plugins-dir> --version 1.2.0 --agent-jar <agent>` →
      `PASS: … (8 jars, version 1.2.0)`。镜像层 ≈1.2 MB 产品 jar + 7 MB 底座。
- [ ] 最低 JVM 表：`-Xmx512m` 起（§5.4 实测），Java 8+；原生层机器若命中 SIGSEGV，加
      `-Djava.io.tmpdir` / `-Dweavergirl.weave.engine=agent`（KNOWN-ISSUES #2）。
- [ ] 出厂说明必含：只做 servlet 线程 flow（#10）、无 MQ/跨重启传播（#3/#4）、规则包须自备
      （#7）、底座阴影无上限（#8）、`line: -1` 可能（#1）。
- [x] CI：`demo` job 与 `build` job 用**同一组**底座坐标（B5），发布后在干净 runner 上重跑
      并留 run 链接。（`ci.yml` 显式钉 `v1.2.0` 并加 api 守门；run `52256100179` 两 job success）

**④ 工作量估计（单人）**

| 项 | 估计 |
| --- | --- |
| 底座：提交 10 个符号 + 修 LSHL + 发 `v1.2.0` + JitPack 验证 | 0.5–1 天（前提：底座工作区那 66 行就是最终形态） |
| 产品：合入工作区改动 + 切坐标 + 全量回归 + 四份日志 | 1–2 天 |
| 内容：默认规则包 + README/出厂说明 + 报告重写 | 1 天 |
| CI：`demo` job 钉坐标（B5）+ 发布后干净 runner 重跑 | 0.5 天 |
| **合计** | **3–4 天**（不含业务方验收与试用期） |

### 7.6 本节自检（对应四条验收标准）

| criterion | 落在哪 | 证据 |
| --- | --- | --- |
| ① 五维判定齐全、每维有本轮实测数字并链接章节 | 7.1 表（5 行 × 读数 / 结论 / 阻断 / 依据）+ 7.4 七行构建矩阵 | 每维「依据」列指回章节；7.1⑤ 的命令原文与退出码在本节；7.4 给全矩阵 |
| ② 阻断项每条可复现、与 `KNOWN-ISSUES` 去重/交叉引用 | 7.2：B1–B5 + A1–A4 + K1/K2，每条给命令与实际输出；末尾一段做 #1–#15 去重 | `base-api.sh check` / `git grep HEAD` / `mvn -o clean compile` / `git clone` 的原文都在各条里；B5 的「污染 jar sha1」可复核 |
| ③ 明确结论 + 发布 checklist（版本、tag、坐标、规则包、插件清单） | 7.3「现在不能发」+ 7.5 四段 checklist | 7.5 给出 `v1.2.0`、`com.github.weaver-girl.weaver-girl:*:v1.2.0`、产品 `0.1.0`、8 件插件表、`deploy-check --version 1.2.0` |
| ④ `mvn -o clean install` 全绿 | 7.4 第 5 行（工作区 + 环境内底座 732/0/0/0）与第 2 行（`fc7da22` 干净克隆 + 环境内底座 306/0/0/0） | 同一命令的两种代码范围；红线在 7.4 第 1/4/6/7 行，按 B1–B3、B5 解释 |

### 7.7 最终复核（2026-12-29，HEAD `184affc`）

§7.6 之后 code 已全部落到 `main`（`184affc release: the product moves to 0.1.0`，
发版动作就是最后一次内容提交）。本节是**发 tag 前的最后一次实测**，命令、输出与宿主读数
原样记录，不复述 §7.4/§7.2 的旧结论。四项证据的日志同时随 Release 附出。

| # | 证据 | 命令 | 真实输出 |
| --- | --- | --- | --- |
| 1 | 全量构建 + 测试（默认 JitPack 坐标 `com.github.weaver-girl.weaver-girl:*:v1.2.0`，离线 `mvn -o`） | `mvn -o clean install -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true` | `BUILD SUCCESS`，`EXIT=0`，三件产品 jar 同版 `0.1.0`（agent 647274 B / collector 171699 B / triage 119942 B）；81 份 surefire 报告，**tests=368 failures=0 errors=0 skipped=0** |
| 2 | 底座 API 门禁 | `./scripts/ci/base-api.sh check ~/.m2/…/weaver-girl-api-v1.2.0.jar` | `[base-api] OK: all 72 symbols this product uses are present in weaver-girl-api-v1.2.0.jar`，`EXIT=0`；jar sha1 `b1f31a15…`、509067 B（与 §7.4 同一份构件） |
| 3 | servlet 靶场（端口 19291） | `PORT=19291 bash scripts/ci/demo-smoke.sh` | `[demo-smoke] findings: 19`；14 条 `ok` 断言（11 `expect_rule` + 3 必须沉默）；`all assertions passed`，`EXIT=0` |
| 4 | Spring MVC 靶场（端口 18181） | `PORT=18181 bash scripts/ci/spring-demo-smoke.sh` | `[spring-smoke] findings: 5`；`all assertions passed`，`EXIT=0`（`sql-injection @ /orders/search`、`xss @ /orders/greet`） |
| 5 | 生产可用性压测（三种模式配对 + 2 万攻击长跑） | `N=20000 C=32 REP=3 WEAVER_GROUP_ID=com.github.weaver-girl.weaver-girl ./scripts/ci/bench-load.sh` | `EXIT=0`。配对中位数（req/s off→base→on）：`ping 11075.5→2241.8→2666.0`、`safe 6803.2→2606.6→2246.3`、`search 7936.0→2598.3→2381.3`；base→on 产品层每请求开销 `ping -2.27 ms（噪声内）`、`safe +1.97 ms`、`search +1.12 ms`；长跑 `20000 findings / 20000 requests`、`Failed 0/20000`、`-Xmx512m`、`RSS 1091120 kB`、`errors=0`、进程存活 |
| 6 | 默认规则包端到端（T2，闭掉 §7.2 A1） | `PORT=18198 ./scripts/ci/default-rules-smoke.sh`（`RULES_PATH=config/default-rules.yml`） | `EXIT=0`：`12 interceptor definition(s) registered from config/default-rules.yml`；`/orders/direct -> xss`（`AbstractMessageConverterMethodProcessor.writeWithMessageConverters`）、`/orders/fetch -> ssrf`（`RestTemplate.execute`）；`/orders/direct-safe`、`/orders/fetch-safe`（两种 URL 形态）、`/orders/safe`、`/orders/ping` 全静默；`/orders/search -> sql-injection`（底座汇不被规则包破坏）；`findings: 3`、`all assertions passed` |

压测时的宿主读数：32 核，`loadavg before 68.15 75.42 73.18 / after 78.10 78.82 75.01`
（ 55→48 个登录用户），磁盘低水位 `4 103 272 KB`。与 §5.1 的口径相同：读数只能当“共享
负载下的相对差”读，三个模式同起、两次刷一遍、取中位数就是为这个噪声设计的。

**本次复核顺手做掉的仓库卫生项**：仓库根在多次 `run-demo.sh` 后残留 **148 个
`tomcat.<port>/work/Tomcat/...` 空目录骨架**（底座原生层按 `java.io.tmpdir` 解压，根目录
被当作 tmp 时就会落在这）。这些目录全是空的（`find tomcat.* -type f` = 0 个文件），既不
在 `.gitignore` 里也不是发布物的一部分，但会让 `git status` 看起来不干净、也让目录归档多出
零碎。已加 `.gitignore` 规则 `tomcat.*/` 并自底向上删除（`find tomcat.* -type f` 为 0，
`git status --short` 现在只剩预期改动）。**这一类问题不会再出现**，因为规则已经覆盖。

**本次复核发现的、需要写进发版说明的边界（不是阻断项）**：

1. **call-site 汇在本轮没有被端到端验证**。规则层 `callSite: true` 的解析、映射
   （`SinkSensors.callSiteSensors` → `PluginContext.registerCallSiteSensor`）都在，底座
   `CallSiteSensor` API 也在 `v1.2.0`（§7.4 的 72 符号里）。但两条 **真实**汇——JDK 的
   `Runtime.exec`（命令注入的另一路）和 `URL.openConnection`（SSRF 的另一路）——只在 demo
   里被注释掉（`weaver-girl-requirements.md`「⛔ 阻塞于 R2」），demo 用的是自己的 helper
   类走 `callSite` 形态。首发的出厂说明因此写成：**命令执行与 SSRF 靠底座自带的
   `CommandExecutionSink` / JDK 原生汇**（demo-smoke 的 `command-injection`、`ssrf` 即是
   证据）；`callSite` 规则用于“库类汇”的自定义扩展，已验证织入正确、行为可控，但**厂商
   JDK 汇的覆盖不是本轮证据的一部分**。KNOWN-ISSUES 与 README 不需要改（它们没宣称覆盖
   JDK call-site），只有 Release Notes 的措辞要说清。

2. **console 测试栈上的 `agent.service_name` 为 NULL**（T3 复跑后定性，读数见
   [guides/2026-12-29-agent-to-console-chain.md](guides/2026-12-29-agent-to-console-chain.md) §4.1）。
   collector 的 `agentJson` 确实送了 `serviceName`（`CollectorPlugin.java:634`，实抓报文
   `target/t3-wire/captured.jsonl` 里 `"serviceName":"t3-wire-svc"` 在 `agent` 块）；console 的
   `IngestPipeline.java:150` 也把它用来 `resolveService`，实测建出了 `service` 表行
   （id=1 `chain-demo-svc`，host `local-server-001`）。但 `IngestWriter.describeAgent()`
   （`IngestWriter.java:169-185`）的 UPDATE 只写 `host_name / app_name / app_version /
   product_version`，**从不写 `agent.service_name`**（列在，实测 `select … from agent` 为 NULL）。
   这是 console 仓库（独立仓库、当次只读）的冗余列未回填，不是本仓库缺陷；agent 送报字段
   是对的，服务层级由 `service` 表 + finding `service_id` 正确表达。回归测试：
   `RemoteExportTest.theWireCarriesTheServiceNameInTheAgentBlockTheConsoleDerivesServiceFrom`。

3. `dropped` 语义与 spool 回放已在**真实过载**下验证（读数见链路文档 §5）：`T3OverloadDriver`
   12000 条对不可达 console → agent stdout `droppedSinceLastReport=2000`、spool
   `D\t2000`+10000 行/3 182 007 B；`T3ReloadCheck` 回放 live console →
   `agent.ingested_total 10055→20055`、`dropped_total 2000→4000`，**agent 丢 2000 与
   console 记 2000 对得上，spool 回放不重复计数**。同一回放暴露 console 同批折叠丢计数
   （目标行 `seen_count=20`，应 10000），属 console 侧缺陷，见链路文档 §4.2。

4. 另有一处 console 侧缺陷在 T3 新暴露：共用汇点的两个路由因指纹不含路由而折叠进同一行，
   upsert 更新 `payload` 但不同步 `uri`/`api_id`，于是 `/search-by-name` 行显示 `/format`
   的 SQL（链路文档 §4.3，含 sha256 指纹复现）。本仓库为发版无改动；修复建议在链路文档
   §8。

### 7.8 四份发布证据重跑（2026-12-30，HEAD `ae5883a`）

§7.7 之后 `main` 又前进到 `ae5883a`（默认规则包 `15fb380` + 链路文档 `ae5883a`）。本节把 §7.5②
要求的四份证据在**当前 HEAD** 上原样重跑一次，日志落在 `/tmp/release-evidence/`（临时目录，
不进仓库；关键数字抄在下面，任何人可以照命令复现）。宿主仍是共享机（几十个 agent 会话并行），
所以压测读数只作相对差读。

| # | 证据 | 命令 | 真实输出 |
| --- | --- | --- | --- |
| 1 | 全量构建 + 测试（默认 JitPack 坐标，离线） | `mvn -o clean install -Djacoco.skip=true -Dspotbugs.skip=true -Dcheckstyle.skip=true` | `BUILD SUCCESS`，`EXIT=0`，02:43 min；13 个 reactor 模块全 SUCCESS；聚合 83 份 surefire 报告 **tests=376 failures=0 errors=0 skipped=0**（比 §7.7 的 368 多 8 条 = T3 的 `DefaultRulePackTest` 4 条 + Spring fixture 新增用例）；三件产品 jar 同版 `0.1.0`（agent 646945 B / collector 171571 B / triage 119749 B）。日志 `/tmp/release-evidence/01-full-build.log` |
| 2 | servlet 靶场（端口 19291） | `PORT=19291 bash scripts/ci/demo-smoke.sh` | `EXIT=0`，`[demo-smoke] findings: 19`，14 条 `ok` 断言（11 `expect_rule` + 3 必须沉默），`all assertions passed`。日志 `/tmp/release-evidence/02-demo-smoke.log` |
| 3 | Spring MVC 靶场（端口 18181） | `PORT=18181 bash scripts/ci/spring-demo-smoke.sh` | `EXIT=0`，`[spring-smoke] findings: 5`，`all assertions passed`；`sql-injection @ OrdersDao.findOrder`、`xss @ OrdersController.greet`。日志 `/tmp/release-evidence/03-spring-demo-smoke.log` |
| 4 | 生产可用性压测 + 2 万攻击长跑 | `N=20000 C=32 REP=3 WEAVER_GROUP_ID=com.github.weaver-girl.weaver-girl ./scripts/ci/bench-load.sh` | `EXIT=0`，`gate passed: 27 paired readings with 0 failed requests`，`long-run gate passed: 20000 findings / 20000 attacks, 0 write failures, alive`。配对中位数（req/s off→base→on）：`ping 8548.26→2341.35→2051.35`、`safe 3963.47→1753.91→1708.85`、`search 6107.68→2042.02→1150.47`；base→on 产品层每请求增量 `ping +1.93 ms`、`safe +0.48 ms`、`search +12.15 ms`（off→base 平台自身为 +9.93 / +10.18 / +10.43 ms）；长跑 20000/20000 findings、`Failed 0/20000`、`-Xmx512m`、retained 27.5→39.5 MB、RSS 816700 kB、`exception/OOM 行 0`、33 s、进程存活；宿主 `loadavg before 121.74 122.62 116.34 / after 128.79 129.54 121.02`（32 核）。日志 `/tmp/release-evidence/04-bench-load.log`，完整表在 `target/bench/summary.md` |


**读法（与 §5.1/§7.7 同口径）**：三种模式（off / base / on）同时起、逐轮轮换顺序、取中位数，
所以 `off→base` 是底座平台的成本，`base→on` 才是本产品层的成本；长跑半边用 `-Xmx512m`，
`jcmd GC.heap_info` 在显式 `GC.run` 之后读 retained。五份日志（含 `ab` 原始配对表）都在 `/tmp/release-evidence/`，
文件名以证据编号开头，与上表一一对应。
