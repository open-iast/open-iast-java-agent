# 两个问题的最终答案：console 挂掉时 finding 与污点链路会怎样，console 正常时链路能否上传成功

**一句话结论：** console 挂掉时，finding 靠「内存双队列 → 优雅停机落 spool → 重启读回 → console 回来后
按正常批次重放」这条路径**一分不丢**（本次实测 `dropped_total=0`、`ingested_total=55`、两端指纹 10=10）；
污点链路（`propagationPath`）跟着 finding 走，**在 spool 行里、在恢复后重放的每一帧里都在**，并且与本地
`flows.jsonl` 逐字一致（51/55 帧对上）。console 不挂掉时，整条链路是通的：wire 上每一帧都带
`propagationPath`（`frames with propagationPath=55`）、console 对 POST 返回 200 并把 finding 入库，
**但 console 至今不存这一字段**——它前端画的「传播路径」是从 `full_stack` 按行切帧重构出来的，
不是链路的回放。console 不落链路这件事，脚本已经做成「缺口反证」：console 一旦开始存，这条断言就该红，
提醒把断言翻过来。

- 断网这一半（T3 之前的现场记录，其中「链路进不了 spool」已被本文 §一 推翻）：[archive/2027-01-02-taint-chain-under-outage.md](../archive/2027-01-02-taint-chain-under-outage.md)
- 在线这一半（T3 之前的现场记录，其中「wire 16 字段没有链路」已被本文 §二 推翻）：[archive/2027-01-02-wire-findings-vs-console-propagation.md](../archive/2027-01-02-wire-findings-vs-console-propagation.md)
- 端到端七幕与全部断言：[guides/2027-01-01-console-outage-recovery-e2e.md](../guides/2027-01-01-console-outage-recovery-e2e.md)
- seam 与 console 侧最小补丁：[design/2027-01-02-propagation-path-on-wire.md](2027-01-02-propagation-path-on-wire.md)

## 一、问题 1：console 全挂掉时，finding 与链路怎么处理

四段，每段都有可复核的锚点：

| 阶段 | finding | 污点链路 | 锚点 |
| --- | --- | --- | --- |
| console 不可达期间（进程仍在） | 进内存双队列，上限 10 000 条 / 32 MB，超出丢最老并计数 | 由 `StoreEngine.report()` 直接追加写本地 `flowFile`，与 console 在线状态无关 | `CollectorRemote.java:44-60`、`:91-100`；`StoreEngine.java:947-975`；独立探针（console 从第一秒不可达仍写出 3 行）见 guides 断网篇 §二 |
| 优雅停机（SIGTERM） | `spill()` 落 spool：`D\t<n>` 计数器、`F\t<finding json>` 每行一条、`R\t<route>`；原子写 | 就藏在 `F` 行里：`F\t…` 的 JSON 含 `propagationPath`、`traceId`、`spanId` | `CollectorRemote.java:303-341`；`CollectorPlugin.java:807-825`；本次实测 spool 20 行 = 19 `F` + 1 `D`，19/19 带链、19/19 带 traceId+spanId |
| 重启（console 仍不在） | `reload()` 读回、把 `D` 行折回计数器、删除 spool（删除是契约） | 随 finding 一起回到待发队列 | `CollectorRemote.java:345-396`；实测 `reloaded 19 findings spooled while the console was unreachable` |
| console 恢复 | 下一个 tick 按正常批次重放，按 `(traceId, sink, source, 调用点)` 去重后入库 | 同一帧里一起重放；wire 上 55 帧全部带链 | `CollectorPlugin.emitFrames` 去重键；e2e `console-route.jsonl` 逐批求和 |

一句话：**链路不需要单独保管**——它从 T3 起就是 finding 的一个字段（`propagationPath`），
所以「finding 不丢」的每一条路径（内存队列、spool、重放）都自动把链路一起带走。断网期唯一没被
覆盖的是非优雅退出（SIGKILL / OOM / 断电不触发 shutdown hook，内存里那一段会丢），这是已知边界，
脚本只覆盖 SIGTERM 这条正常运维路径。

## 二、问题 2：console 不挂掉时，链路能不能上传成功

能到 console 门口，到不了 console 的库。两端都要说清楚，否则「上传成功」会被读成一句含糊的话：

**agent → wire（成立）。** `frame field union (17)` 里含 `propagationPath`，`frames with propagationPath=55`；
按 `(traceId, sink, path)` 与本地 `flows.jsonl` 逐条对账，`matched=51/55`、`mismatched=0`；
另有 4 帧属于本地 file 没记的 trace（`unrecorded`，只计数不判红）。反证：把每帧的链改写（`reorder` 或
`blank`）后这三条断言立刻打红（分别 3 条 / 2 条 FAIL、`EXIT=1`），说明它们是按内容对账而不是只认字段名。

**console 收下（成立但不入库）。** 每个 POST 都是 200；finding 行入库、rule id / 方法 / 切片 /
traceId+spanId 与 file 端一致（两轮实跑 distinct 10=10、指纹元组完全相同）。但读
`information_schema.columns` 没有 chain 命名的列，`payload` 里也没有 `propagationPath`
（`rows whose payload mentions propagationPath: 0`）。三处丢弃的机制（反序列化丢、落库列不含、payload
回写只带 17 参）与最小补丁（`FindingReport`、`FINDING_COLUMNS`、`V5` 迁移、`json()`、`PropagationMapper`）
见 [design/2027-01-02-propagation-path-on-wire.md](2027-01-02-propagation-path-on-wire.md) §实测。

因此「确定链路能上传到 console 成功吗」的准确答案是：**agent 侧已经成功发出去并被 console 接收（200），
console 侧尚未存储**。这是一个有损但不报错的状态；console 补丁合并之前，谁能看到链路取决于 agent
本地的 `flows.jsonl` 与 e2e 的 witness journal，而不是 console 的页面。

## 三、这套结论现在由哪条命令守住

`bash scripts/ci/console-e2e-offline.sh` 一次跑完七幕，退出码 0 即下列断言全绿（本次两轮连续通过）：

- 断网期：`ok no spool file yet`、`ok the spool grew`、`ok the spool carries the cut-point's own finding`、
  `ok the spool carries the chain: 19 of 19`、`ok 19 spooled finding(s) carry traceId/spanId`
- 恢复期：`ok the recovered pull registered the cut-point`、`ok distinct fingerprints: file run 10 = console 10`、
  `ok tuples identical`、`ok rule ids match`
- 链路：`ok frame field union … propagationPath`、`ok frames with propagationPath 55`、
  `ok the wire reproduces the flow file: 51 of 55`、`ok no wire chain contradicts the flow file`、
  `ok no flow entry went missing on a trace that reached the console`、
  `ok the console keeps no chain`（console 开始存链时这条翻面）
- 零丢失：`ok the agent itself dropped nothing`（spool `D`=0）、
  `ok the wire never carried a dropped count`（每批 `dropped=0`）、`ok agent.dropped_total=0`

反证开关：`E2E_CHAIN_MUTATION=blank|reorder` 让同一命令必须退出 1，两条都已实跑验证。

## 四、遗留风险

1. **console 落链路需要 console 侧补丁**（上表五个位置 + 一条迁移），agent 无需再改。补丁合并前，
   console 的「传播路径」视图是调用栈重构，与链无关；合并后要把 `console-e2e-offline.sh` 与
   `t2-wire-probe.sh` 的「console 无链路列」断言一起翻过来，否则会把「修好了」误判为失败。
2. **`dropped_total` 是混合计数**：agent 自报丢与 console 自身 ingest 失败（如 `api_service_id_fkey`
   导致整批事务回滚）写同一列。脚本已拆开判：agent 侧看 spool `D` 与 wire `dropped`，console 侧失败
   只留 `note`。见 e2e 指南第五节最后一条。
3. **非优雅退出不 spool**（SIGKILL/OOM/断电）；**spool 单窗口**（上次未消费就被覆盖）；**flowFile 无轮转**。
   三条都写在 guides 断网篇的「已知边界」。
