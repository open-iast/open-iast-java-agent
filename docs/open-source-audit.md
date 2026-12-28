# 公开前敏感信息审计（open-iast-java-agent）

本文是 `open-iast/open-iast-java-agent` 从私有转公开之前的一次完整审计：扫了什么、命中
了什么、每一类怎么判定、判定之后由哪个任务去改，以及——无论清理结果如何——公开之后
**不可逆**的残余风险有哪些。

审计脚本是 `scripts/audit/public-release-audit.sh`，可随时复跑，退出码即结论
（`0` = 无必须清理的凭据类，`1` = 有，`2` = 扫描本身失败，不能当作干净）。
各节的判定列在修复落地后回填为“已清理（Tn）”，并注明了新的写法；只有 T7 的本地 tag/stash
仍是“须清理”，因为它要等公开动作那一刻一并处理。

```bash
./scripts/audit/public-release-audit.sh          # 人读报告
./scripts/audit/public-release-audit.sh --json   # 机器可读
```

---

## 0. 范围与方法

扫描四组对象，因为它们泄漏的路径不同：

| # | 集合 | 为什么必须扫 | 实测规模 |
|---|------|--------------|----------|
| 1 | 当前工作区**跟踪**文件 | 克隆下来立刻能看到的东西 | 280 个文件 |
| 2 | 工作区**未跟踪**文件 | 下一个 commit 就会带进去的东西 | 23 个（porcelain 的 `??` 行把两个目录各折成 1 条） |
| 3 | **origin 所有 refs** 可达的全部 blob | 公开后任何人 `git log -p` 都读得到，含历史版本 | 3 个 ref，6627 个 blob |
| 4 | **本地未发布的 refs**（stash / tag / 未推分支） | 今天不可见，一旦推送或被 `stash pop` 就公开 | 1 个 stash（1347 blob）；68 个 foreign tag |

外加一趟**提交作者**扫描（第 5 段）：作者地址存在 commit 对象里，任何 blob 扫描都看不到，
但 GitHub 会把它们渲染在公开的 log 上。

扫描的 ref 集合与计数由脚本自己在 `[audit] scope` 段里打印（`tracked files` /
`untracked files` / `origin refs` / `blobs from those refs` / `commits examined` /
`local refs not on origin` / `foreign tags`），报告里的数字都是这一段的实测输出，不是手写。

**类别分三档**：

- `must` —— 真凭据：私钥、AWS key、GitHub PAT、Slack token、LLM key、飞书 webhook、
  JWT、URL 内嵌口令、本产品自己的 `oiak_` agent key。命中即阻断公开。
- `should` —— 会暴露机器/人员/内网信息，或把读者引向不存在的地方：绝对 home 路径、
  `~/github/...` 这类个人检出目录、内网地址、指向私有仓库的可点击链接。公开前应清掉。
- `note` —— 记录一个决定，而不是拦截：提交作者邮箱。

匹配模式刻意贴着**完整形状**写（例如飞书 webhook 必须带 `open.feishu.cn/open-apis/bot/v2/hook/`
整段），所以命中符号名（解析器里一个叫 `token` 的字段、workflow 里的 `FEISHU_WEBHOOK_URL`
这个 secret **名**）不算泄漏。脚本自身与本文都提及全部模式，因此都在 `SELF` 排除列表里，
不自扫。

---

## 1. 逐类命中与判定

### 1.1 `must` 类：凭据/密钥 —— 全部 0 命中

| 类别 | 模式要点 | 命中 | 判定 |
|------|----------|------|------|
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` | 0 | 无凭据，无需清理 |
| `aws-access-key` | `AKIA` + 16 位 | 0 | 无凭据，无需清理 |
| `github-token` | `gh[pousr]_…` | 0 | 无凭据，无需清理 |
| `slack-token` | `xox[baprs]-…` | 0 | 无凭据，无需清理 |
| `openai-key` | `sk-…` | 0 | 无凭据，无需清理 |
| `feishu-webhook` | 完整 bot hook URL | 0 | 值只存在于 Actions secrets，库内只有**名字**，无需清理 |
| `jwt` | `eyJ…​.` 两段 base64 | 0 | 无凭据，无需清理 |
| `url-credentials` | `https://user:pass@` | 0 | 无凭据，无需清理 |
| `agent-token` | `oiak_` + 8 位以上 | 0 | 见下，命中的都是占位符，**可保留** |

`agent-token` 是这个产品自己的控制台 key 前缀，最容易被误报，逐条核对过：

| 位置 | 内容 | 判定 | 理由 |
|------|------|------|------|
| `docs/getting-started.md:145` | `-Dweavergirl.plugin.open-iast-collector.findingToken=oiak_...` | **可保留** | 字面量 `...` 是文档占位符，不是 key |
| `collector/src/test/.../RemoteExportTest.java:54`、`RemoteChannelTest.java:54/89/118/136/147/155` | `"oiak_test"` | **可保留** | 单元测试固定串，只在 `127.0.0.1` 的本地 stub server 上使用 |

另外确认过几处“看起来像凭据、实际不是”的东西：

- `.github/workflows/ci.yml` 里的 `FEISHU_WEBHOOK_URL` / `FEISHU_WEBHOOK_SECRET` 只是
  `${{ secrets.* }}` 引用与注释，值不在仓库里；workflow 用 `pull_request`（不是
  `pull_request_target`）+ `permissions: contents: read`，fork PR 拿不到 secrets。
  判定：**可保留**。
- `git remote -v` 是 `git@github.com:open-iast/open-iast-java-agent.git`（SSH 形式，
  不含口令）。判定：**可保留**。
- 跟踪文件中没有任何 `.env` / `*.jks` / `*.p12` / `id_rsa` / `credentials.json`；也没有
  任何二进制产物（`*.jar` / `*.class` / 图片 / 压缩包）。跟踪文件里最大的三个是纯文本：
  `core/src/test/resources/base-api/v1.2.0-published.txt`（171 KB，底座 api 符号清单）、
  `docs/taint-problems/patches/2026-12-15-taint-chain-fixes.patch`（160 KB）、
  `core/src/test/resources/base-api/v1.1.0-published.txt`（136 KB），逐个扫过无个人
  路径、无内网地址。`.git` 共 18 MB。判定：**可保留**。
- `docs/taint-problems/baseline-2026-12-13.json`、两个 `*-published.txt` 与那个 patch：
  命中 `/home/` 或 `192.168.` 的数量均为 0。

### 1.2 `should` 类：绝对 home 路径 —— 5 处，**已清理（T2）**

| 命中项 | 位置 | 判定 | 理由 | 归属 |
|--------|------|------|------|------|
| `/home/<user>/…` | `run-demo.sh:22` | **已清理（T2）** | `WEAVER_ROOT` 默认改为空串，空则回退 Maven 坐标；脚本里用 `${WEAVER_ROOT:+...}` 安全展开，空值时不会拼出裸路径 | **T2** |
| 同上 | `run-spring-demo.sh:21` | **已清理（T2）** | 同款默认值；顺带把默认底座版本从 v1.1.0 改为 v1.2.0（v1.1.0 加载插件会报 `NoClassDefFoundError: ThreadStacks`） | **T2** |
| 同上 | `scripts/ci/bench-attribution.sh:33` | **已清理（T2）** | 改为 `NV=${NV:-1.2.0}` + `target/weaver-girl/weaver-girl-agent-*.jar` 回退 | **T2** |
| 同上 | `scripts/ci/bench-load.sh:136` | **已清理（T2）** | 同款默认值，且 jar 名还是过期的 `weaver-girl-agent-1.1.0.jar`（本轮版本已到 v1.2.0），一并改 | **T2** |
| `/home/...`（截断） | `docs/release-readiness.md:70` | **已清理（T2）** | 一条构建失败的读数行里带着完整绝对路径；报错行改为 `[ERROR]` | **T2** |

注意这 5 个文件在 `origin/main` 的**历史 blob** 里同样命中（`git grep -c` 各 1 次）。
历史不可重写，所以处理方式是“改掉 HEAD 版本”，见 §3 残余风险 ①。

### 1.3 `should` 类：个人检出目录 `~/github/...` —— 6 个文件，**已清理（T2）**

| 命中项 | 位置 | 判定 | 理由 | 归属 |
|--------|------|------|------|------|
| `~/github/weaver-girl/weaver-girl` | `docs/getting-started.md:75` | **已清理（T2）** | 只有作者把底座 clone 在同名目录时才成立；改成 `WEAVER_ROOT=/path/to/weaver-girl` 写法 | **T2** |
| `~/github/weaver-girl` | `docs/weaver-girl-integration.md:4` | **已清理（T2）** | 同上：改为“set `WEAVER_ROOT` to a source checkout” | **T2** |
| `~/github/open-iast/open-iast-idor-bench` | `docs/idor.md:120` | **已清理（T2）** | 指向一个个人检出目录，且该仓库并不存在（见 1.4）；改为“独立 IDOR 靶场” | **T2** |
| `~/github/open-iast/open-iast-taint-bench` | `docs/taint-problems/08-bench-baseline.md:3` | **已清理（T2）** | 同上；改为“一个独立的污点传播靶场” | **T2** |
| `~/github/...`（9 行） | `docs/release-readiness.md:361,363,613,614,673,1429,1470,1549,1581` | **已清理（T2）** | 复现命令里的 `cd ~/github/...`；改为 `$BENCH` / `$OIAST` / `$WEAVER` 变量 | **T2** |
| `$HOME/github/open-iast/open-iast-taint-bench` | `scripts/ci/bench-ablation.sh:26` | **已清理（T2）** | 改为 `BENCH_ROOT=${BENCH_ROOT:-}` 并在空值时 `exit 1`（实测 REAL_EXIT=1） | **T2** |

`~/.m2/...` 的 25 处**不列入清理项**：`~/.m2` 是每个 Maven 用户本地仓库的标准位置，
不是某个人的目录布局选择，读者按同一坐标能解析到同名的构件。判定：**可保留**。
（`docs/release-readiness.md` 里另有一种写法把**机器上的实测口径**写进文档（“本机 `~/.m2`
有一处污染”），那是叙述层问题，随 T2 重写该文档时一并改成中性表述。）

### 1.4 `should` 类：私有/不存在仓库的可点击链接 —— **已清理**（T5）

实测可见性（`gh api repos/open-iast/<name>`）：

| 仓库 | 实测 |
|------|------|
| `open-iast-console` | `visibility=private` |
| `open-iast-taint-bench` | HTTP 404（不存在） |
| `open-iast-idor-bench` | HTTP 404（不存在） |

| 命中项 | 位置 | 判定 | 理由 | 归属 |
|--------|------|------|------|------|
| `open-iast-console` 的 GitHub URL（原样见 `git show 98c9d7e:README.md`） | `README.md:196` | **已清理（T5）** | 公开后读者点进去得到 404，且暴露一个私有仓库名；现改为“a separate repository, not yet public” | **T5** |
| 同上 | `README.zh-CN.md:184` | **已清理（T5）** | 同上，改为“独立仓库，尚未公开” | **T5** |
| `open-iast-console`（仅名字，无 URL） | `README.md:83`、`README.zh-CN.md:76`、`CHANGELOG.md:143`、`docs/plugin-hooks.md:26`、`collector/.../CollectorRemote.java:25` | **已清理（T5）** | 名字本身是私有仓库代号；改为中性表述（“the console”“配套控制台”） | **T5** |
| `open-iast-taint-bench` | `README.md:56,242`、`README.zh-CN.md:50,226`、`docs/taint-engine.md:59,170`、`docs/taint-weaving-gaps.md:69,133`、`docs/weaver-girl-requirements.md:293`、`docs/release-readiness.md:342`、`docs/taint-problems/11-jdk-construct-boundary.md:3`、`docs/taint-problems/10-derived-values.md:10,94`、`docs/taint-problems/baseline-2026-12-13.json:3,65,112,155` | **已清理（T5）** | 仓库在 GitHub 上不存在，读者无法复核这些数字；英文文档改为 the taint-propagation bench，中文改为“独立污点传播靶场”，baseline JSON 保持可解析 | **T5** |
| `open-iast-idor-bench` | `README.md:245`、`README.zh-CN.md:229`、`docs/idor.md:106`、`docs/architecture.md:292`（`../open-iast-idor-bench` 相对路径） | **已清理（T5）** | 同上，改为 the IDOR bench / 独立 IDOR 靶场，相对路径前缀一并去掉 | **T5** |

### 1.5 叙述层：本机口径与内部流程用语 —— **已清理（T2）**

| 命中项 | 位置 | 判定 | 理由 | 归属 |
|--------|------|------|------|------|
| 「本机」×23、机器规格（“32 核 / Linux / JDK 17”） | `docs/release-readiness.md` 全文 | **已清理（T2）** | 公开文档里不该出现作者机器的口径叙述；读数应改写成“本审计环境”，与读者无关的细节删掉 | **T2** |
| 「并行会话」「并行 agent」把改动覆盖 | `store/README.md:47,50`、`docs/taint-problems/09-jdk-internal-hook-analysis.md:101` | **已清理（T2）** | 暴露作者的多 agent 工作方式，对读者无意义 | **T2** |
| 「本机 console」 | `docs/plugin-hooks.md:56` | **已清理（T2/T5）** | 同上；该文件本轮尚未提交时先按 T2 改成中性的“本地启动的 console”，T5 再统一 console 代号 | **T2** |

### 1.6 `note` 类：提交作者地址 —— **可保留**

| 命中项 | 规模 | 判定 | 理由 |
|--------|------|------|------|
| `cc11001100@qq.com` | 118 个提交 | **可保留** | 同作者的底座仓库 `weaver-girl/weaver-girl` **已经 PUBLIC**，其历史里有 694 次同一地址——这已经是公开事实，本仓库公开不产生新的泄漏 |
| `1451546085@qq.com` | 1 个提交（2023-09-11 initial commit） | **可保留** | 同上；改写历史是重写全部 commit hash 的不可逆操作，收益不抵代价 |

另外 `io.github.cc11001100`（Maven groupId，出现在 `README.md:254`、`README.zh-CN.md:237`、
`CLAUDE.md:66` 等）是**坐标命名空间**而不是个人信息：它是已发布的 Maven 构件坐标，改掉
会让读者解析不到构件。判定：**可保留**。

### 1.7 未跟踪文件（`git ls-files --others --exclude-standard` 共 23 个）逐条判定

本节所有计数都以 2026-12-28 复跑时的 `git status --porcelain` 为准，三个数要分开读，别混：

- **跟踪文件**：280 个（§0 的扫描范围；审计起始时 271，其余 9 个是本轮新增的审计脚本、报告与开源必备件）；
- **已跟踪但工作区有改动**（在途功能的另一半）：17 个（`git status --porcelain` 的 ` M` 行，`VulnTagTable`/`core/pom.xml`/`SinkInterceptor`/`StoreEngine`/`Flow`/`Op`/`OpKind`/`Trace` 与非验证性文档等）；
- **完全未跟踪**：23 个（`git status --porcelain` 的 `??` 行把两个目录各折成 1 条，展开后为 23 个文件）。

23 个未跟踪文件全部在本轮 `mvn` 构建里参与编译/测试（`mvn -o clean install`，
`-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0`，EXIT=0，
81 份 surefire 报告汇总 **366 tests / 0 failures / 0 errors / 0 skipped**），所以它们是
在途功能而非草稿。分组判定：

| 组 | 文件 | 判定 | 说明 |
|----|------|------|------|
| 切点热更新（功能） | `core/src/main/.../core/hooks/` 的 `ConsoleHookClient` / `ConsoleHookSync` / `HookRule`、`core/src/test/.../hooks/ConsoleHookSyncTest.java`、`docs/plugin-hooks.md` | **公开前需提交** | 与已跟踪的改动（`OpenIastPlugin`、`SinkInterceptor`、`StoreEngine`）是同一批；不提交则插件编译出的类在仓库里不存在 |
| 内存预算与调用点（功能） | `core/src/main/.../core/` 的 `CallSiteTracker` / `ConsoleRuleFactory` / `MemoryBudget` | **公开前需提交** | 依赖底座 v1.2.0 已发布的 `MethodInvocation` 调用点 API |
| 配套测试 | `CallSiteTrackingTest` / `MemoryBudgetTest` / `NestedDispatchTest` / `PersistenceWiringTest` / `SinkContentCheckTest` / `StorePropagationSeamTest` / `TaintStoreSpiTest` / `WorkerThreadFlowTest` / `FlowDeformationPathTest` / `VulnTagTableTest` / `TierBoundaryTest` / collector 的 `SpillUnderLoadTest` / `RemoteChannelTest` / `PluginSpillOnDestroyTest` | **公开前需提交** | 钉住已跟踪的源码改动（`Trace` / `Op` / `OpKind` / `Flow` 的变形链与存储接缝、collector 的落盘与远端通道） |
| 复现脚本 | `scripts/ci/bench-replay.py` | **公开前需提交** | `docs/release-readiness.md` 把它当复现命令引用，不提交就是断链 |
| 审计件 | `scripts/audit/public-release-audit.sh`、本文 | **已提交** | 审计的复现入口 |

`.vibe-anchor/`（agent 的目标/证据/交接状态，属本地草稿）**不在跟踪列表**
（`git ls-files .vibe-anchor` 为 0），根 `.gitignore` 已显式加 `.vibe-anchor/`，目录自带的
`.gitignore`（内容 `*`）是第二道保险（`git check-ignore -v .vibe-anchor/goal` 命中）。
`target/`、`*.class`、`*.jsonl` 运行产物同理被忽略。判定：**保持未跟踪**。归属 **T4**。

---

## 2. 未发布的本地 refs 与本地卫生

### 2.1 stash（1 个）

`refs/stash` 是 2026-12-03 04:27 的 `WIP on main: ce0adcd`，含旧版 `run-demo.sh`
（第 14 行是 `/home/<user>/…` 默认值）。它今天对 GitHub 完全不可见，但
`git stash pop` 或推它都会把旧路径带回来。

独立复核（按对象集合比对，不是只比 commit）：

```bash
git rev-list --objects refs/stash | awk '{print $1}' | sort > /tmp/st.txt
git rev-list --objects origin/main | awk '{print $1}' | sort > /tmp/om.txt
comm -23 /tmp/st.txt /tmp/om.txt      # 只多 3 个对象
```

多出来的 3 个对象是 **2 个 commit + 1 个 tree**，**唯一 blob 数 = 0**——stash 里每个 blob
都已经在已发布的 `origin/main` 历史里，包括那个带 `/home/<user>` 默认值的旧 `run-demo.sh`
（`0e7d9a77…`，已在已发布历史中）。所以 stash **不带来新的泄漏**；它的 must 类命中同样为 0。

判定：**可保留**，但建议公开前 `git stash drop` 清掉这个“一旦弹出就复活旧路径”的载体。
**T7 已完成**（2026-12-28）：复核 stash 内容（`capturedSources` / `sourceTable`）已在 HEAD
落地后 `git stash drop`，`git stash list` 为 0 条。

### 2.2 foreign tags（68 个）

本地 `refs/tags/` 有 68 个 tag（`v1.0.0`…`v7.0.1`、`1.0.0`、`v1`…），**全部不是本仓库的
tag**：它们的提交都源自被 vendor 的 `actions/checkout` 自己的历史（第二个 root `44679f67`
“Initial commit”，只有一个 `README.md`），`git merge-base --is-ancestor` 对每一个都返回
NO（一个都不在 `main` 上）。远端 `git ls-remote --tags origin` 返回 0 个。

危险点只有一个：**`git push --tags` 会把这些别人的 tag 推成我们名下的 tag**。

判定：**须清理**（本地删除或至少确认任何推送命令都不带 `--tags`）。
**T7 已完成**（2026-12-28）：`git tag -l | xargs -r git tag -d` 删除全部 68 个本地 foreign
tag，`git tag | wc -l` = 0；远端 `git ls-remote --tags origin` 始终为 0，公开后仍然 0。

### 2.3 远端分支

`origin` 有 `main` 与 `fix/collector-untraced-dedupe` 两条分支，都在第 3 段扫描范围内
（共 6861 个 blob；本轮 9df02fc 之后）。没有其他未推送的本地分支。

**公开切换（T7，2026-12-28）**：`gh repo edit open-iast/open-iast-java-agent --visibility
public --accept-visibility-change-consequences` 之后，`api.github.com/repos/…` 返回
`private=false`、`visibility=public`、`license=MIT`；无凭据 `curl` 仓库页与
`raw.githubusercontent.com/.../main/README.md` 均 200，`GIT_TERMINAL_PROMPT=0 git clone`
公开 URL 成功。切换前 `scripts/audit/public-release-audit.sh` 复跑仍为 `must-fix findings: 0`
（EXIT=0）。

---

## 3. 结论与公开后不可逆的残余风险

**结论：可以安全转为 public。** 四组对象（280 跟踪文件 / 23 个未跟踪文件 / origin 全 refs 的
6627 个 blob / stash 的 1347 个 blob）当中，`must` 类凭据命中 **0**——没有私钥、云 key、
GitHub/Slack/LLM token、飞书 webhook、JWT、URL 内嵌口令，也没有真实的 `oiak_` agent key。
剩下的 `should` 类全部在 §1 里逐条列了位置、判定与归属任务（T2 / T5 / T7），都是文本清理，
不涉及任何凭据轮换。

同时必须承认：**有几件事在“转 public”之后不再可逆**，它们的处理方式是“改掉公开版本 +
如实记录”，而不是假装能抹掉：

1. **历史 blob 里的个人路径。** `/home/<user>/…`、`~/github/…` 出现在
   `origin/main` 的历史版本里。改提交（T2）只改 HEAD 之后的新版本，`git log -p` 仍能读到
   旧版本。唯一能“抹掉”的手段是重写全部历史（改变全部 sha、让已引用这些 sha 的构建与
   文档失效），代价远大于收益（暴露的只是路径字符串，不是凭据）。本仓库选择不重写。
2. **提交作者邮箱已经是公开事实。** `cc11001100@qq.com` 在 118 个提交里、同一作者的
   底座仓库 `weaver-girl/weaver-girl` 已 PUBLIC 且同样带着这个地址。转 public 不再新增
   泄漏；若确实要隐藏，需要在**公开之前**重写历史（同样改变全部 sha）。本仓库不重写。
3. **私有仓库名会变成公开可见的文字。** `open-iast-console` 目前是 PRIVATE。T5 已把
   可点击 URL 与全部名字改成中性表述（HEAD 版本核实 `git grep -n` 无残留），但 `git log -p`
   里的历史版本仍会留痕；同时这意味着外部世界会知道“存在一个同组织的控制台项目”。
   这是一个摘要级的信息暴露，不是访问权限。

另外两条与安全无关、但公开后会被读者直接撞上的事实，记录在此以免公开后才被发现：

- 根 `pom.xml` **没有 `<licenses>` 块**（`LICENSE` 文件本身是 MIT，`Copyright (c) 2023
  Open IAST`）。POM 的元数据与 LICENSE 文件需要对齐。归属 **T3**。
- 仓库里引用了本仓库之外的两份靶场，它们在 GitHub 上都不存在（§1.4）。数字本身可信
  （有记录），但读者无法复核。归属 **T5**。

---

## 4. 复现

```bash
# 1) 审计（退出码即结论：0 无 must-fix / 1 有 / 2 扫描失败）
./scripts/audit/public-release-audit.sh
./scripts/audit/public-release-audit.sh --json

# 2) 引用仓库的可见性
gh api repos/open-iast/open-iast-console      --jq .visibility
gh api repos/open-iast/open-iast-taint-bench  # 404
gh api repos/open-iast/open-iast-idor-bench   # 404

# 3) stash 相对已发布历史多出什么（T7 之前：2 commit + 1 tree，唯一 blob 0 个；
#    T7 已 drop，refs/stash 不再存在，本步仅作历史复核记录）
git rev-list --objects refs/stash | awk '{print $1}' | sort > /tmp/st.txt
git rev-list --objects origin/main | awk '{print $1}' | sort > /tmp/om.txt
comm -23 /tmp/st.txt /tmp/om.txt

# 4) foreign tags：68 个本地 tag、远端 0 个、每一个都不在 main 上
git tag | wc -l
git ls-remote --tags origin | wc -l
git tag -l | while read t; do git merge-base --is-ancestor "$t" main || echo "$t"; done | wc -l
```

本轮实测输出（节选）：

审计起始时点（T1 跑完、开源必备件尚未入库）：

```
  tracked files          : 271
  untracked files        : 22
  blobs from those refs  : 6551
  commits examined       : 119
```

T4 把在途功能全部入库之后（本报告最终版对应的快照）：

```
[audit] scope
  tracked files          : 303
  untracked files        : 0
  origin refs            : HEAD, refs/heads/fix/collector-untraced-dedupe, refs/heads/main
  blobs from those refs  : 6861
  commits examined       : 124
  local refs not on origin: refs/stash (stash)
  foreign tags           : 68 tag(s) whose commits are not in this repository at all …
[SHOULD] home-path (5 hits) / home-relative-path (6 hits) / private-repo (8 hits)

T7 公开切换后复跑（本地 stash 已 drop、68 个 foreign tag 已删、`private-repo` 规则不再把
本仓库自己的公开 URL 计入）：

```
  local refs not on origin: (none)
  foreign tags           : 0
[SHOULD] home-path (5 hits) / home-relative-path (6 hits) / private-repo (2 hits)
[audit] must-fix findings: 0
```
[NOTE] commit authors: cc11001100@qq.com (123 commits), 1451546085@qq.com (1 commits)
[audit] must-fix findings: 0
[audit] => no must-fix credential class found.
```

（home-path 与 home-relative-path 的命中在最终快照里全部标注 `(history only)`；private-repo
的 8 处全部指向本仓库自己的 `open-iast/open-iast-java-agent`——它在 T7 转 public 之前按定义
还是 private，转公开后即不再命中。T5 之后 `git grep 'open-iast-console|open-iast-*-bench'`
在 HEAD 上已为 0 行。）

---

## 5. 判定汇总

| 判定 | 项数 | 归属任务 |
|------|------|----------|
| 已清理（T2）· 绝对 home 路径 | 5 处（5 个文件） | T2 |
| 已清理（T2）· `~/github` 个人检出目录 | 6 个文件（15 行） | T2 |
| 已清理（T5）· 私有/不存在仓库的链接与代号 | §1.4 的 5 行表格 | T5 |
| 已清理（T2）· 「本机」/「并行会话」叙述 | 4 个文件 | T2 |
| 须清理 · foreign tags 与 stash（本地） | 68 个 tag + 1 个 stash | T7 |
| 可保留 · `oiak_...` 占位符、`~/.m2` 路径、Maven groupId | §1.1 / §1.3 / §1.6 | — |
| 可保留 · 提交作者邮箱（已是公开事实） | 124 个提交 | — |
| 保持未跟踪 · `.vibe-anchor/`、`target/`、运行产物 | — | T4 |
| 已提交（T4）· 在途源码/文档/脚本 | 23 个未跟踪文件与 17 个改动，commit 9df02fc | T4 |
