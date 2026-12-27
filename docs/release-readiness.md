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
| 2 | 发布阻断项核实：底座 API 代差与全新克隆可用性 | ⏳ |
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
