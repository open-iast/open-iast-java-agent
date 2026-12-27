# 发布就绪评估（open-iast-java-agent）

> 本文用**可复现实测**回答一个问题：这个仓库当前的污点链路追踪能力，到什么程度了，
> 能不能作为一个成熟产品发布。
>
> 所有读数都在 2026-12-27 于本机（32 核 / Linux / JDK 17 编译、`<release>8</release>` 产物、
> 离线 `mvn -o`）实跑获得；每条都给出可重跑的命令。凡是没跑过的数字都不写。

章节结构（后续任务逐节补齐）：

| 节 | 内容 | 状态 |
| --- | --- | --- |
| 1 | 当前读数复核：三种坐标的构建 / 单测 / demo 端到端 | ✅ 已完成 |
| 2 | 发布阻断项核实：底座 API 代差、全新克隆可用性、守门测试 | ✅ 已完成 |
| 3 | 靶场缺口归因：224 条 GAP 拆到产品层 / 底座 / 平台 | ⏳ |
| 4 | 真实框架入口验证：Spring MVC 控制器端到端 | ⏳ |
| 5 | 生产可用性测量：请求开销、内存与长跑稳定性 | ⏳ |
| 6 | 可部署性：发布产物与部署契约自检 | ⏳ |
| 7 | 发布就绪判定（结论） | ⏳ |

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

**本机 `~/.m2` 有一处污染**：坐标 A 的路径
（`~/.m2/repository/com/github/weaver-girl/weaver-girl/weaver-girl-api/v1.1.0/weaver-girl-api-v1.1.0.jar`）
被一次本地源码构建覆盖过——`_remote.repositories` 里写 `>jitpack` 骗过了 Maven，
但文件 sha1 是 `1721984a2d54ddb62e198884d09e0a7c3a41aa16`、大小 486478 B、修改时间 12-24 05:45，
既不是 A 也不是 B。所以**要测真实的已发布底座，必须用干净的本地仓库**：

```bash
cp -al ~/.m2/repository /tmp/m2jit                                   # reflink 拷贝满库，离线可用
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
| ④ | 工作区 | A 已发布底座 | `-Dmaven.repo.local=/tmp/m2jit -DskipTests`（只编译） | **BUILD FAILURE**：`core` 编译失败，18 类错误 / 40 行 `[ERROR] /home/...` |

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
- **工作区（并行会话的未提交改动）硬依赖底座源码版未发布的 API**：`api/util/ThreadStacks`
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
(cd apidiff/src && unzip -q ~/.m2/repository/io/github/cc11001100/weaver-girl-api/1.1.0/weaver-girl-api-1.1.0.jar)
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
| 脚本 × 源码底座 | 同上换 `~/.m2/repository/io/github/cc11001100/weaver-girl-api/1.1.0/...jar` | `EXIT=0`，`all 70 symbols … present` |
| 测试 × 源码底座（默认） | `mvn -o test -pl core -Dtest=BaseApiGateTest -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.1.0` | 2 tests 全绿，`EXIT=0` |
| 测试 × 真 JitPack tag | 同上加 `-Dopeniast.base.jar=/tmp/m2jit/.../weaver-girl-api-v1.1.0.jar` | 1 失败（`theBaseInUseProvidesEverySymbolTheSourcesName`），信息点名 9 个符号 + 判定「published JitPack v1.1.0 tag (2026-12-10) [sha1 524d6d50…]」；另一条 `thePublishedSnapshotStillDescribesTheTag` 仍绿 |
| 测试 × 本机被覆盖的中间版 jar | `-Dopeniast.base.jar=~/.m2/repository/com/github/weaver-girl/.../weaver-girl-api-v1.1.0.jar` | 1 失败，只缺 `TaintBridge#inheritedScopeId` —— 证明守门能分辨「哪一版底座」而不只是「好/坏」 |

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

- 用**当前本机这份源码底座 jar**（`44b1cae4…`，工作区构建出来的）→ 编译通过，因为那个 jar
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
