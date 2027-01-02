# 文档索引

本目录是 `open-iast-java-agent` 的长期文档。新增文档放入对应类别子目录
（`plans/` `audits/` `design/` `ops/` `guides/` `notes/` `archive/`），
文件名 `YYYY-MM-DD-<slug>.md`，并在这里补一行索引。`docs/` 根目录只保留本索引
与历史遗留的单篇文档（迁移随下一次大改逐步收敛）。

## 入门与总览

| 文档 | 内容 |
| --- | --- |
| [getting-started.md](getting-started.md) | 安装、启动、第一条 finding |
| [architecture.md](architecture.md) | 模块划分与数据流（插件的切点、污点、上报、研判） |
| [weaver-girl-integration.md](weaver-girl-integration.md) | 与切面底座 weaver-girl 的分工与接入约定 |
| [weaver-girl-requirements.md](weaver-girl-requirements.md) | 对底座 API 的需求清单与阻塞项 |

## 规则与引擎

| 文档 | 内容 |
| --- | --- |
| [rules.md](rules.md) | 规则 YAML 全字段、sink 目录、分级 |
| [taint-engine.md](taint-engine.md) | 污点引擎的使用面：scope、切片、传播、汇 |
| [taint-weaving-gaps.md](taint-weaving-gaps.md) | 织入覆盖缺口与已知边界 |
| [taint-problems/](taint-problems/) | 按问题归档的污点传播缺陷记录 |

## 能力与审计

| 文档 | 内容 |
| --- | --- |
| [capability-audit.md](capability-audit.md) | 与 DongTai 等参考实现的能力对照与本方缺口 |
| [open-source-audit.md](open-source-audit.md) | 开源发布前的审计记录 |
| [release-readiness.md](release-readiness.md) | 发版标准、证据与边界说明（v0.1.0） |

## 功能模块

| 文档 | 内容 |
| --- | --- |
| [idor.md](idor.md) | IDOR 检测模型（身份-资源绑定、跨请求比对） |
| [triage.md](triage.md) | 研判层（可利用性、误报、修复建议） |
| [ai.md](ai.md) | AI 判定引擎的通用底座 |
| [plugin-hooks.md](plugin-hooks.md) | TaintStore SPI 与 hook 规则热更新 |

## 工程

| 文档 | 内容 |
| --- | --- |
| [ci.md](ci.md) | CI 作业、门禁与通知；发布流水线（tag → 自检 → GitHub Release） |

## 运维与容量

| 文档 | 内容 |
| --- | --- |
| [ops/2027-01-01-agent-scale-api-capacity.md](ops/2027-01-01-agent-scale-api-capacity.md) | 数万台 agent 下 console API 的实测容量（三端点 QPS / 每请求 DB 事务）、热点代码定位、Redis 接入与失效设计、限流/背压/验收指标 |

## 指南

| 文档 | 内容 |
| --- | --- |
| [guides/2026-12-29-agent-to-console-chain.md](guides/2026-12-29-agent-to-console-chain.md) | Agent → Console 上报链路：报文契约、实测读数、三处异常定性 |
| [guides/2026-12-30-reporting-channel.md](guides/2026-12-30-reporting-channel.md) | 上报链路协议（字段级）：wire shape、批量/重试/spool/心跳、两端差异清单、本地联调步骤 |
| [guides/2027-01-01-agent-console-link-inventory.md](guides/2027-01-01-agent-console-link-inventory.md) | Agent ↔ Console 全链路实测台账：每条链路（上报/心跳/切点/热更新/缓存）的实测状态与证据 |
| [guides/2027-01-01-hooks-hot-reload-e2e.md](guides/2027-01-01-hooks-hot-reload-e2e.md) | 切点拉取与热更新端到端实测：一条命令跑通 console 改规则 → agent 注册 → 产出 finding → 304 → 撤下 |
| [guides/2027-01-01-console-outage-recovery-e2e.md](guides/2027-01-01-console-outage-recovery-e2e.md) | Console 断线 → 恢复端到端实测：断网期 finding 与污点链路落 spool 不丢、切点不被撤、恢复后重拉生效、两端指纹一致、wire 链路逐条对账 + console 不存链路的反证 |

## 历史归档

| 文档 | 内容 |
| --- | --- |
| [archive/2027-01-02-taint-chain-under-outage.md](archive/2027-01-02-taint-chain-under-outage.md) | 已被取代：写于 T3 之前，「链路进不了 spool」的现场记录（当前结论见 [design/2027-01-02-findings-and-chains-across-outages.md](design/2027-01-02-findings-and-chains-across-outages.md)） |
| [archive/2027-01-02-wire-findings-vs-console-propagation.md](archive/2027-01-02-wire-findings-vs-console-propagation.md) | 已被取代：写于 T3 之前，「wire 16 字段没有链路」的现场记录（当前结论同上） |

## 设计

| 文档 | 内容 |
| --- | --- |
| [design/2027-01-01-hooks-sync-contract-tests.md](design/2027-01-01-hooks-sync-contract-tests.md) | hooks 同步器与客户端的单测契约：27 个用例的矩阵、三个真实缺陷（陈旧拒绝/无互斥/stop 不等在飞） |
| [design/2027-01-01-hook-pull-pacing.md](design/2027-01-01-hook-pull-pacing.md) | 切点拉取热路径降载：keep-alive 实测纠偏（真正掉连接的是错误 body）、有界 drain、自链式退避+抖动、默认向后兼容与变异验证 |
| [design/2027-01-02-propagation-path-on-wire.md](design/2027-01-02-propagation-path-on-wire.md) | 变形链挂到 finding：跨插件 seam 选 plugin.exports（对比 PluginServices/ThreadContext）、单槽 ThreadLocal 按 observer 参数对齐、wire 新字段；附 console 实测（接收 200 但三处丢弃）与最小补丁建议（FindingReport/IngestWriter/V5 迁移/PropagationMapper） |
| [design/2027-01-02-findings-and-chains-across-outages.md](design/2027-01-02-findings-and-chains-across-outages.md) | 两个问题的最终答案：console 挂掉时 finding+链路四段处理（内存/spool/reload/重放）与实测；console 正常时链路上线 51/55 对账、console 接收 200 但不入库；哪些断言守住结论、遗留风险 |
