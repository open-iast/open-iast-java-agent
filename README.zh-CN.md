# open-iast-java-agent

[English](README.md) | **简体中文**

一个构建在 [Weaver-Girl](https://github.com/weaver-girl/weaver-girl) 切面底座之上的
**IAST（交互式应用安全测试）** Java 探针。它跟随每一次真实请求，在污点数据从 HTTP 入口
传播到数据库、命令、模板、文件、重定向、SSRF、反序列化等汇点的路径上判定漏洞，并给出
可运营的 finding：规则 id、严重级、污点切片、应用调用点、请求路由、调用栈与研判结论。

> **本仓库不实现任何切面能力。** 字节码织入、插件生命周期、类加载器隔离、事件总线与
> 污点引擎全部由 Weaver-Girl 提供。本产品只做 IAST 的另一半：规则、源汇、finding 分级
> 与上报。这一分工来自 Weaver-Girl 自身的
> [定位文档](https://github.com/weaver-girl/weaver-girl/blob/main/docs/positioning.md)，
> 也是本产品插件只依赖 `weaver-girl-api`、从不依赖 `weaver-girl-core` 的原因。

## 目录

- [为什么是 Weaver-Girl](#为什么是-weaver-girl)
- [能力总览](#能力总览)
- [快速开始](#快速开始)
- [安装发布版](#安装发布版)
- [接入真实应用](#接入真实应用)
- [一条 finding 长什么样](#一条-finding-长什么样)
- [文档](#文档)
- [模块](#模块)
- [验证与基准](#验证与基准)
- [环境要求](#环境要求)
- [许可证](#许可证)

## 为什么是 Weaver-Girl

Weaver-Girl 的定位表把 IAST 拆成两半：

| IAST 的一半 | 属于谁 |
| --- | --- |
| 源/汇规则、finding、上报策略 | **本仓库（产品层）** |
| 污点数据流、方法/字段/异常拦截、事件导出 | Weaver-Girl（底座） |

所以本仓库的每一个模块只编译依赖 `weaver-girl-api`（`provided`）；发布物里不带
`weaver-girl-agent.jar`，运行时把本仓库的插件 jar 放进底座的 `plugins/` 目录即可。需要
新的切点时，先问底座的注册表/插件机制能否表达；能就用注册表，不能才用底座提供的逃生口
`PluginContext.registerTransformer`。当前版本连一个 `ClassFileTransformer` 都不持有：
sink 的"调用前 / 调用点"检查都通过底座注册表 `registerSinkSensor` /
`registerCallSiteSensor` 表达（见 [docs/architecture.md](docs/architecture.md)）。

## 能力总览

### 污点传播（复用底座引擎）

底座的 `taint=true` 负责 JDK 内部的字符串、容器、线程与进程传播。在
独立污点传播靶场的 3516 条实测用例（共 3527 条，11 条跳过：一条平台边界、
一条无法安全织入的 intrinsic）上，**真实传播漏报为 0**，已知误报 7 条（全部是有记录的
取舍，见 [docs/taint-problems/12-native-asm-jdk-hooks.md](docs/taint-problems/12-native-asm-jdk-hooks.md)）；
2026-12-15 复核。产品层只补底座看不见的部分：应用方法级的 **propagator** 规则（mapper、
DTO 拷贝、`Map.put`、序列化边界…）。

### 检测能力

| 能力类别 | 说明 |
| --- | --- |
| **注入类 sink** | SQL、命令执行、模板、LDAP、XPath、HQL、NoSQL、EL、JNDI、反射、SMTP |
| **Web 安全 sink** | XSS、SSRF、开放重定向、路径穿越、文件写入、XXE、反序列化、ReDoS |
| **源面** | HTTP 参数 / 头 / Cookie / URI / 请求体（servlet 与 Spring MVC） |
| **跨服务传播** | `x-open-iast-taint` 头把污点摘要随调用链带过 HTTP 边界 |
| **IDOR / 越权** | 身份-资源绑定 + 跨请求比对，并对"缺失鉴权检查"给出廉价信号 |
| **RASP 阻断** | `block: true` 规则命中后先报再拒绝调用（`Taint.setBlockThrows`） |
| **净化与标签** | 编码净化器同时写产品标签与底座 `Taint.exemptFromSink`，避免误报 |
| **研判层** | 启发式（离线）或 LLM 判定可利用性 / 误报 / 修复建议 |

规则是**数据**：源、汇、净化器、传播器、IDOR 鉴权器都写在 YAML 里，由
`RulePackLoader` 加载并映射成底座拦截器。只有规则表达不了的（例如需要"调用前"语义的
汇）才写代码，并走 `sensor: true`。规则语法见 [docs/rules.md](docs/rules.md)。

### 上报与控制台

- **离线 JSONL**：每条 finding 一行，`target/open-iast-findings.jsonl`。
- **控制台**：批量 POST 到配套控制台的 agent 上报接口，控制台按指纹去重。
  同一条 finding 同时携带 `entryRoute`（如 `GET /orders/42`）、`clientIp` 与应用调用栈，
  便于把 finding 归到具体 API。
- **上报信道**：请求线程只做入队，独立守护线程按控制台的批次上限发送，缓冲区同时受条数与
  字节上限约束。每次 POST 都携带 agent 自描述（主机、应用、版本、项目），控制台落在 agent
  行上；心跳让无流量的 agent 保持 ONLINE。2xx 才视为送达，其余整批回队；控制台不可达期间被
  拒收的 finding 在关停时落盘、下次启动续传，缓冲区满时丢弃的条数上报到 `dropped_total`。
- **API 映射采集**：被动读取 Spring MVC 的 `@RequestMapping` / `@GetMapping` 等注解
  （ASM 私有 shade，不污染宿主），为控制台的 "项目 → 应用 → 服务 → API" 模型提供路由。

## 快速开始

```bash
mvn clean package          # 构建产品插件与演示靶场
./run-demo.sh              # 在 Weaver-Girl agent 下启动靶场（默认 127.0.0.1:18080）
```

另一个终端：

```bash
curl "http://127.0.0.1:18080/search?q=1'%20OR%20'1'='1"          # SQL 注入
curl "http://127.0.0.1:18080/greet?name=%3Cscript%3Ealert(1)%3C/script%3E"  # XSS
curl "http://127.0.0.1:18080/exec?cmd=id"                            # 命令注入
curl "http://127.0.0.1:18080/file?name=../../../etc/passwd"          # 路径穿越
curl "http://127.0.0.1:18080/redirect?to=http://evil.example"        # 开放重定向
curl "http://127.0.0.1:18080/ssrf?url=http://169.254.169.254/"       # SSRF
curl "http://127.0.0.1:18080/order?id=42"                            # IDOR
cat target/open-iast-findings.jsonl
```

每条请求产生一条分级 finding。完整的部署与开关见
[docs/getting-started.md](docs/getting-started.md)。

## 安装发布版

每个 `v0.x` tag 都会成为一个 GitHub Release：三件产品 jar、出厂规则包，发售说明由 CHANGELOG
自动生成。底座**不在这里重打包**——它来自底座自己的 Release，两边的版本必须对齐：

| 内容 | 来源 | 版本 |
| --- | --- | --- |
| `weaver-girl-agent-*.jar` | [底座 Release](https://github.com/weaver-girl/weaver-girl/releases) | 本仓库 `.github/workflows/release.yml` 的 `env` 钉定（`WEAVER_VERSION`，当前 `v1.2.0`） |
| `weaver-girl-plugin-servlet`、`-plugin-jdbc`、`-runtime-taint`、`-runtime-json-events`、`-runtime-management-api` | 底座 Release 的 `dist.zip` 里的 `plugins/` 目录 | 同一个底座 tag |
| `open-iast-agent`、`open-iast-collector`、`open-iast-triage` | 本仓库最新 Release | tag 本身（当前 `0.1.0`） |

产品 jar 用两种方式声明它需要的底座版本。manifest 里没有；每个 jar 的
`META-INF/weaver-girl-plugin.properties` 里的 `plugin.minimumAgentVersion` 有（0.1.0 为
`1.2.0`），由 `scripts/ci/deploy-check.sh` 读取：声明的底座新于暂存的 agent 时，自检在两个版本号
都点名的情况下 FAIL——否则加载器会照常接受，并在第一次织入时变成 `NoSuchMethodError`
（见仓库 `CLAUDE.md` 的类加载器铁律）。

1. 下载底座的 `dist.zip` 并解压，得到 agent jar 与装有上述能力 jar 的 `plugins/` 目录。
2. 下载本 Release 的三件 `open-iast-*.jar` 与 `default-rules.yml`，把三件 jar 放进同一个
   `plugins/` 目录。
3. 让 agent 指向目录、配置与规则包，并打开 JDK 传播：

   ```bash
   java -javaagent:weaver-girl-agent-1.2.0.jar=plugins=/path/to/plugins,config=/path/to/iast.yml,taint=true \
        -jar your-app.jar
   ```

   `taint=true` 不可省：没有它底座不织入字符串/进程传播，产品侧的检测会退化为尽力而为。

启动前先跑一遍发布流水线用的同一套检查：

```bash
./scripts/ci/deploy-check.sh /path/to/plugins \
    --version 1.2.0 --agent-jar weaver-girl-agent-1.2.0.jar --product-version 0.1.0
```

它断言目录里恰好是所需 jar（每个版本各一份）、产品 jar 不夹带底座内部类或 ByteBuddy、每个
产品 jar 的 SPI 三件齐全、每个产品 jar 声明的 `plugin.minimumAgentVersion` 不高于暂存的 agent、
agent/能力/产品版本对齐。暂存代码本身是 `run-spring-demo.sh`；
发布 workflow 驱动它并对它产出的目录跑这套检查，因此用户手工重建的路径就是流水线验证过的
路径。

## 接入真实应用

1. 把 Weaver-Girl agent 与被织入的能力 jar 放进同一个 `plugins/` 目录。
2. 把本产品的插件 jar 也放进该目录：

   ```
   plugins/
     weaver-girl-plugin-servlet.jar        # 打开请求污点 scope、捕获参数
     weaver-girl-plugin-jdbc.jar           # SQL 汇
     weaver-girl-runtime-taint.jar         # JDK 字符串/容器/进程传播
     open-iast-agent.jar                   # 本产品：规则与分级
     open-iast-collector.jar               # 本产品：JSONL / 控制台上报
     open-iast-triage.jar                  # 可选：研判层
   ```

3. 启动应用：

   ```bash
   java -javaagent:weaver-girl-agent.jar=plugins=/path/to/plugins,taint=true \
        -Dweavergirl.plugin.open-iast.rulesPath=/path/to/rules.yml \
        -jar your-app.jar
   ```

`taint=true` 是必须的：没有它，JDK 字符串/进程的污点传播不会生效。不提供规则包时，
产品仍会对底座内置的 SQL、命令执行等汇做默认分级。仓库自带一份面向真实 Spring MVC 应用的
规则包 [`config/default-rules.yml`](config/default-rules.yml)：Spring 消息转换器上的 `xss` 汇、
`RestTemplate` 上的 `ssrf` 汇，以及 `HtmlUtils.htmlEscape` 净化器；把 `rulesPath` 指向它或你
自己的包即可。覆盖范围与边界见 [docs/rules.md](docs/rules.md)。

## 一条 finding 长什么样

```json
{
  "ruleId": "sql-injection",
  "severity": "CRITICAL",
  "sink": "sql",
  "source": "http.parameter:q",
  "argument": "SELECT id, name FROM users WHERE name = '1' OR '1'='1'",
  "start": 41,
  "end": 53,
  "className": "com.example.openiast.demo.Database",
  "methodName": "findUser",
  "line": 37,
  "entryRoute": "GET /search",
  "clientIp": "127.0.0.1",
  "stackTrace": "com.example.openiast.demo.Database.findUser(37)\ncom.example.openiast.demo.VulnerableServlet.service(40)",
  "traceId": "c1de871f7a0bf529aa1e2e30347fe960",
  "timestamp": 1796914604611
}
```

- `source` 标明攻击者数据从哪个入口进入（`http.parameter:q`、`http.header:x`、
  `http.cookie:sid`、`http.uri` 或产品自定义源标签）。
- `argument` 是到达汇点的值；`start` / `end` 标出其中属于污点的**切片**，只报切片而非
  整个值。
- `className` / `methodName` / `line` 是**应用层**调用帧。JDK、容器与底座自身插件的帧
  会被过滤，所以 SQL 类 finding 定位在构建 SQL 的应用方法，而不是 JDBC 插件的内部 advice。
- `entryRoute` / `clientIp` / `stackTrace` 把 finding 直接归到一条请求与一个 API。

## 文档

| 主题 | 文件 |
| --- | --- |
| 为什么底座是 Weaver-Girl、产品层与底座如何分工 | [docs/weaver-girl-integration.md](docs/weaver-girl-integration.md) |
| 模块图、finding 路径、传感器注册表与请求路由 | [docs/architecture.md](docs/architecture.md) |
| 部署、运行、开关、如何读一条 finding | [docs/getting-started.md](docs/getting-started.md) |
| 规则包格式（源、汇、净化器、传播器、标签、分级） | [docs/rules.md](docs/rules.md) |
| 面向 Spring MVC 的默认规则包（覆盖范围、边界、如何验证） | [`config/default-rules.yml`](config/default-rules.yml)、[docs/rules.md § Default pack vs custom pack](docs/rules.md#default-pack-vs-custom-pack) |
| 逐项切点能力审计（每个钩子落在 Weaver-Girl 的哪） + DongTai 差距分析 | [docs/capability-audit.md](docs/capability-audit.md) |
| 污点传播引擎：分层、覆盖度、剩余缺口 | [docs/taint-engine.md](docs/taint-engine.md) |
| 深潜：两大硬问题（区间放大、数据变形/断链） | [docs/taint-problems/](docs/taint-problems/README.md) |
| IDOR 检测：身份-资源绑定、值追踪、独立靶场 | [docs/idor.md](docs/idor.md) |
| 研判层：在纯污点之上的启发式/LLM 决策 | [docs/triage.md](docs/triage.md) |
| `ai`：通用 AI 底座（LLM 客户端 + JEV 式判定引擎） | [docs/ai.md](docs/ai.md) |
| 底座需求单（本产品对 Weaver-Girl 提出的问题与复验） | [docs/weaver-girl-requirements.md](docs/weaver-girl-requirements.md) |
| CI 作业、靶场断言与飞书通知（密钥只放 Actions Secrets） | [docs/ci.md](docs/ci.md) |
| Agent → Console 上报链路：报文契约、实测读数、三处异常定性 | [docs/guides/2026-12-29-agent-to-console-chain.md](docs/guides/2026-12-29-agent-to-console-chain.md) |
| 全部文档索引 | [docs/README.md](docs/README.md) |
| 版本变更记录 | [CHANGELOG.md](CHANGELOG.md) |
| 本版已知问题与原因 | [KNOWN-ISSUES.md](KNOWN-ISSUES.md) |

| 配套 Web 控制台（上报接口 + UI） | 独立仓库，尚未公开 |

## 模块

| 模块 | 职责 |
| --- | --- |
| `common` | 规则模型、`Finding`、YAML 规则加载、污点标签/位置模型——纯 Java |
| `iast-api` | `OpenIAST` 门面，供其它插件调用打标/判定 |
| `ai` | 通用 AI 底座：OpenAI 兼容 `LlmClient` + JEV 式判定引擎（信号规则、LLM 引擎、兜底流水线）。不含 IAST 知识 |
| `idor` | IDOR 引擎：身份-资源关联（与污点正交） |
| `store` | 污点图的引用式存储堆：检查点、引用计数、预算熔断、子图/合并/查询 |
| `taint-persistence` | 按需把旧的图形编码到有界磁盘区并读回的持久化层（让大请求不占满堆） |
| `core` | `open-iast` WeaverPlugin：规则 → 拦截器，finding 分级 |
| `agent` | 打包出的产品插件 jar（SPI + shade 的 SnakeYAML） |
| `collector` | 第二个插件：JSONL 导出 + 控制台上报 + 路由采集（自包含） |
| `triage` | 建立在 `ai` 之上的决策层：启发式 / LLM 研判 |
| `modules` | 故意有漏洞的演示靶场 |
| `spring-demo` | 第二个演示靶场：同一 agent 下跑 Spring Boot 的 servlet/控制器路由 |

## 验证与基准

交付前本仓库的约定是必须**实际跑通**，而不是只编译：

- `mvn clean install` 全绿（Java 8 字节码，JUnit 5）；`core` 的端到端测试用底座
  `weaver-girl-testkit` 在进程内真实织入，不是模拟。只有本地已安装底座时才用 `mvn -o`。
- `./run-demo.sh` 起靶场后，按 `demo-smoke.sh` 的请求复现全部 8 类被断言的 sink
  （`sql`、`xss`、`command-execution`、`path-traversal`、`ssrf`、`redirect`、`idor`、`template`）
  与其规则 id，以及跨服务传播，全部写入 `target/open-iast-findings.jsonl`；
  `/order-checked`、`/safe-greet` 与相对路径 `/redirect` 按设计沉默。

以上两步在每个 push 和 PR 上由 GitHub Actions 自动执行：

- `.github/workflows/ci.yml` —— `构建与测试` 作业跑 `mvn clean install`，并把测试条数汇总进
  通知；`靶场端到端` 作业跑 `scripts/ci/demo-smoke.sh`，逐条路由断言该出现的规则与必须沉默
  的路由，失败时把整份 findings 打进日志。两条作业的结论都会推送到飞书群，消息里带分支、
  提交、耗时、测试结果、findings 统计与运行链接。
- 飞书的 webhook 与签名密钥只存在于仓库的 Actions Secrets（`FEISHU_WEBHOOK_URL`、
  `FEISHU_WEBHOOK_SECRET`），仓库与工作流文件里没有它们；Fork PR 拿不到 Secrets，通知自动
  跳过。本地验证脚本自身：`FEISHU_DRY_RUN=1` 只打印将要发送的卡片，不发请求。

引擎本身由两个独立靶场持续验证（同组织下的单独仓库，不在本仓库内）：

- 独立污点传播靶场 —— 3527 条用例，覆盖度本身即测试；2026-12-15 复核为
  3516 实跑 / 11 跳过（一条原生边界、一条 JIT 偶发，均有文档记录），**真实传播漏报 0**，
  已知误报 7 条（有记录的取舍）。
- 独立 IDOR 靶场 —— IDOR 的值追踪与跨请求比对靶场。

## 环境要求

- JDK 8+（发布字节码目标 Java 8；底座与本产品在同一批 JVM 上运行）。
- Maven 3.6+。
- Weaver-Girl 构件：默认从 JitPack 解析 `com.github.weaver-girl.weaver-girl:*:v1.2.0`（根 pom 的
  默认坐标）。若底座是本地源码 `./mvnw install` 装的，用
  `-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0` 覆盖坐标，
  之后即可 `mvn -o` 离线构建。
- 运行时需要 Weaver-Girl agent 及其能力 jar——本仓库不发布它们；`run-demo.sh` 优先使用
  本地源码构建的底座（`WEAVER_ROOT`），没有时从 Maven 解析同一版本。

## 参与、安全与社区

- [CONTRIBUTING.md](CONTRIBUTING.md) —— 构建、测试、分支约定，以及一次改动必须包含什么。
- [SECURITY.md](SECURITY.md) —— 漏洞的私下报告渠道，以及 CI secrets 模型。
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) —— Contributor Covenant 2.1。
- [docs/open-source-audit.md](docs/open-source-audit.md) —— 本仓库公开前的敏感信息审计。

## 许可证

[MIT](LICENSE)
