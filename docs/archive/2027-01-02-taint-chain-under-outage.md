# Console 断网期：finding 靠什么保住，污点链路去了哪儿

> **已被取代（2027-01-02）。** 本文写于 T3 之前，结论「链路只落本地 flowFile、进不了 spool」已经过时：`propagationPath` 现在是 finding 的字段，跟着 finding 一起进 spool、一起重放。保留作现场记录，当前结论见 [design/2027-01-02-findings-and-chains-across-outages.md](../design/2027-01-02-findings-and-chains-across-outages.md)。

**一句话结论：** finding 有完整的持有与重放路径——内存双队列（条数 10 000 / 字节 32 MB 双上限）
→ SIGTERM 优雅停机 `spill()` 落 `D`/`F`/`R` 三行 → 下次启动 `reload()` 读回并删文件 → console
回来后按正常批次重放，两轮实测 `dropped_total=0`、`ingested_total=55`。**污点变形链走的是另一条
路**：它由 `StoreEngine.report()` 在请求结束时**直接追加写本地 `flowFile`，从设计上就与 console
的在线状态无关**（console 全程不可达的探针里照样写出 3 行）；但它的 `trace` 字段只是一个固定的
类名（`service.VulnerableServlet`），不带 traceId/spanId/sink 调用点，**既进不了 spool，也无法按
traceId 与任何一条 finding 对上**。也就是说：断网期「finding 不丢」成立，「链路随 finding 一起
保住」**不成立**——链路在断网期根本没进过上报队列。

- 断网恢复的完整七幕实测见 [2027-01-01-console-outage-recovery-e2e.md](../guides/2027-01-01-console-outage-recovery-e2e.md)；
  本文只补它没有覆盖的一半：**链路**。
- 全部读数来自本机实跑：`target/console-e2e-offline/t1/`（e2e 全量）+ 该目录下的独立探针。

## 一、断网期的 finding：三个数字与它们的出处

一次完整的 `bash scripts/ci/console-e2e-offline.sh`（console 由 SIGTERM 杀掉、demo 继续服务、
优雅停机、重启、console 同库重启）实测：

```
act C: console rows 13 -> 13        —— 断网期 console 一行未增
act D: spool 20 line(s): 19 finding(s), 0 route(s), 1 dropped-counter line(s)
act E: reloaded 19 findings spooled while the console was unreachable；spool 文件被删
act G: agent.dropped_total=0  agent.ingested_total=55
        distinct fingerprints: file run 10 = console 10（指纹元组逐个相同）
```

| 数字 | 在哪里产生 | 语义 |
| --- | --- | --- |
| `dropped_total=0` | `CollectorRemote.boundLocked()`（`CollectorRemote.java:198-207`），`MAX_PENDING=10_000`（`:54`）/ `MAX_PENDING_BYTES=32MB`（`:57`） | 超出上限时**丢最老**、`droppedSinceLastReport++`（`:98`/`:205`）；断网窗口没触到上限，所以为 0。它**不**证明任何时长都不丢。 |
| spool `19 F` + `1 D` | `CollectorPlugin.destroy()`（`:807`）→ `flushRemote()` → `CollectorRemote.spill()`（`:303-341`） | `F\t<finding json>` 每行一条，`D\t<n>` 记录本次 spill 前的丢弃计数，`R\t<route>` 是路由事件。原子写（`.tmp` + `ATOMIC_MOVE`），空缓冲直接 return、不建文件。 |
| `ingested_total=55` | console 侧计数，由 agent 正常批量 POST 送达 | 在线期 + 断网期两批之和（55 是本次实跑总数，不是「36+19」这类固定拆分）。`reload()`（`:345-396`）读回后 `deleteIfExists(spool)`，未删除就读第二次会重复，所以删除是契约的一部分。 |

去重：重放的旧 finding 并不是无脑重发。`CollectorPlugin.emitFrames`（`:322-352`）按
`trace:<traceId>|sink|source|callerClass.callerMethod:line` 建 key（无 span 时退化为
`scope:<id>`、两者都没有才退化成 `sink|source`），`exportedKeys.add(key)` 返回 false 就直接丢弃。
也正因为 key 里带了 `traceId` 和调用点，**它本身就是「finding 可以被关联」的那把钥匙**——
缺的只是链路侧没有同样的键（见第三节）。两端 `distinct fingerprints 10 = 10` 是这条去重的实证。

## 二、断网期的污点链路：写向 `flowFile`，与 console 无关

链路（sink + sources + `KEEP -> TRIM -> CONCAT -> KEEP` 这样的变形序列）不是 finding 的字段，
它由 store 侧单独导出。唯一写入点在：

- `core/src/main/java/com/github/java/sec/openiast/core/StoreEngine.java:947-975` — `report(Trace, List<Flow>)`：
  `if (flowFile == null || flows.isEmpty()) return;` 之后对 `flowFile` **追加**一行
  `{"trace":"<Trace.name()>","flows":[{"sink":…,"sources":[…],"path":"<Provenance.format(…)>"}]}`。
  异常吞掉（"reporting must never break the request"）。

为了排除「e2e 里 flowFile 只是碰巧有输出」这种可能，单独做了一个探针
（`target/console-e2e-offline/t1/flows-probe.sh`）：把 `consoleUrl` 与 `findingUrl` 都指向
`http://127.0.0.1:1`（端口 1 无人监听，console 从第一秒就不可达），跑 3 条 `/search` 后优雅停机。
实测：

```
flows while CONSOLE IS DOWN: 3 line(s)
{"trace":"service.VulnerableServlet","flows":[{"sink":"sql","sources":["http.parameter:q"],"path":"KEEP -> TRIM -> CONCAT -> KEEP"}]}
（×3，逐字节相同）
collector upload failures logged: 2
flows after graceful stop: 3 line(s)          —— 停机没有再写、也没有丢
spool after graceful stop: …/t1/spool-probe.txt
```

结论有两半：

1. **不受在线状态影响**：console 从未成功连过一次，flowFile 依然在每次请求结束时被写出。
   上报失败只体现在 collector 的 `upload failed`（2 次，对应重排队）。
2. **不进 spool**：同一探针的 spool 首行是 `D\t0`，次行是 `F\t{…17 个字段…}`——`ruleId / severity /
   sink / source / argument / start / end / className / methodName / line / traceId / spanId /
   entryRoute / clientIp / stackTrace / timestamp`，**没有 `path`，没有 `flows`**。
   指令路径只有一条：`CollectorPlugin.emitFrames` 尾部对 `findingUrl` 与 `findingFile` 二选一
   （`CollectorPlugin.java:364`），spool 只保存送进远程队列的那份 JSON；`flowFile` 的写入完全在
   这条路之外，由 `StoreEngine` 直接落盘，agent 停机时不会对 flowFile 做任何收尾。

## 三、为什么「链路」目前关不到 finding 上

`trace` 字段取的是 `Trace.name()`，而它的来源是
`core/.../CrossServiceInterceptor.java:32`：

```java
engine.begin("service." + inv.getTarget().getClass().getSimpleName());
```

于是 `target/open-iast-flows.jsonl`（本轮 e2e 期间由 968 行增至 1027 行）里每一行的 `trace`
都是同一个字符串 `service.VulnerableServlet`，键只有 `trace` / `flows` 两个。它不带
traceId、spanId，也不带 sink 的 `className/methodName/line`，而 finding 的 wire 报文里恰好
带这三个调用点字段却**不带 path**。两侧各缺对方的那一半：

| | finding（wire / spool） | 链路（flowFile） |
| --- | --- | --- |
| 关联键 | `traceId` + `spanId` + `className:methodName:line` | 只有 `Trace.name()` = `service.<类名>` |
| 变形链 | 无 | 有（`path` 的 `KEEP -> …` 序列） |
| 断网期去处 | 内存队列 → spool → 重放 | 直接落本地文件，不进队列、不进 spool |

因此断网期能做到的是「finding 一条不丢」；链路虽然也没丢（本地文件完整），但它留在 agent 本地，
且无法回答"这条 path 属于哪一次请求的哪一条 finding"。这条缺口属于「链路挂到 finding 并随
finding 上报」的范围，见下一份工作项；本文只负责把现状钉死。

已知边界（本任务范围内的全部）：

- **SIGKILL / OOM / 断电不 spool**：`spill()` 的注释写明 "Called at shutdown"
  （`CollectorRemote.java:296-302`），调用方是 `CollectorPlugin.destroy()`
  （`CollectorPlugin.java:807-825`），而后者只由底座 shutdown hook 触发；非优雅退出那条路径的
  缓冲会丢。spool 格式（`D`/`F`/`R` 每行一条）本身倒是抗半写的，`reload()` 会跳过被截断的末行。
- **上限是硬截断**：`MAX_PENDING=10_000` 与 `MAX_PENDING_BYTES=32MB` 同时生效，任一触顶就丢最老；
  断网时长一旦超过这个容量，`dropped_total` 就不再是 0。
- **flowFile 不轮转、无上限**：`report()` 是纯追加，没有任何大小/行数控制，长期运行会一直长。
- **spool 只有一个窗口**：`spill()` 用 `REPLACE_EXISTING` 覆盖同名文件；如果上一次的 spool 还没被
  `reload()` 消费就再次停机，后一次会覆盖前一次。
- **一个 fork/子进程写的位置**：`flowFile`/`spoolFile` 都是单一路径，多个 JVM 同时指向同一文件
  会交错追加；本仓库的部署形态是每个应用进程一组路径，尚未验证同机多实例共享路径的语义。
