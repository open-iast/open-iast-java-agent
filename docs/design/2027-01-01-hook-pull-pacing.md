# 切点拉取热路径的降载：连接复用、指数退避与抖动

2027-01-01 · T4 交付 · 涉及 `core/.../hooks/{ConsoleHookClient,ConsoleHookSync,HookPullPacing}.java`

## 1. 问题与先期纠偏

任务原描述假设「每次 `new HttpURLConnection` 所以每次新建 TCP，需要改成持久连接/连接池」。
写代码前先用裸 socket 服务器（自己数 `accept()`）在 **JDK 11 与 JDK 21** 上各测一轮，结论与假设
相反的部分必须先纠正，否则会去重实现一个 JDK 已经有的东西：

| 场景（3 次请求 / 同一 client 实例） | 建立的 TCP | 结论 |
|---|---|---|
| `200`/`304` 正常路径 + `disconnect()` | **1** | JDK 的 keep-alive 池本来就复用；自建连接池是重复实现 |
| 错误应答（500）不读 body 就 `disconnect()` | **3** | 真正的缺陷在这里 |
| 错误应答先 drain body 再 `disconnect()` | **1** | 修复方案成立 |

另两条实测（都是测试设计需要的）：同一个 `HttpURLConnection` 对象重复
`getResponseCode()` → `IOException: stream is closed`（对象不可复用，只能复用底层 socket）；
服务器关掉空闲池连接后同一对象重试仍能成功（`connectTimeout`/`readTimeout` 各 2s，两版 JDK 一致）。

**不要用 `com.sun.net.httpserver` 做这个测量**：JDK 19+ 的 `HttpServer` 默认**不解析它自己写出
的 keep-alive 头**（也不发 `Connection: keep-alive`）却会粘住 socket，数出来的连接数没有意义；
JDK 11 反而每请求一条连接。所以测试服务器是手写的 HTTP/1.1（`ServerSocket` + accept 循环 +
每连接一个 serve 线程）。

## 2. 改动

### 2.1 失败路径也要把连接还回去（`ConsoleHookClient`）

```java
if (status / 100 != 2) {
  drain(connection.getErrorStream());          // 有界：MAX_ERROR_DRAIN_BYTES = 64KB
  throw new IOException("console answered HTTP " + status);
}
```

不 drain ⇒ JDK 认为这个连接还是脏的，只能丢掉；drain 之后失败也是一条 TCP。错误 body 是小
JSON，64KB 之外就不是我们要读的东西了，直接放弃这条连接。状态码仍是唯一的诊断依据
（`drain` 自己吞 IO 异常，测试 `aFailedAnswerStillReportsTheStatusWhenItsBodyCannotBeRead`
锁住这一点）。

连接打开方式抽成可注入的 `Function<URL, HttpURLConnection> connections`（包内可见），单测注入
计数器；生产路径仍是 `ConsoleHookClient::openConnection`。

### 2.2 自适应定时器（`ConsoleHookSync.tick` + `HookPullPacing`）

`scheduleWithFixedDelay` 没法在运行时改间隔，换成**自链式调度**：每个 tick 结束时按当前状态
把下一个 tick 自己排上去。

```java
private void tick(HookPullPacing pacing, Consumer<PullOutcome> onTouched) {
  boolean reachedConsole;
  try {
    PullOutcome outcome = syncNow();
    reachedConsole = true;
    if (!outcome.notModified && onTouched != null) { onTouched.accept(outcome); }
  } catch (Throwable failed) { reachedConsole = false; errors++; }
  consecutiveErrors = reachedConsole ? 0 : consecutiveErrors + 1;
  ScheduledExecutorService going = scheduler;
  if (going == null) { return; }                        // stop() 已经跑了，别再排
  long delay = pacing.delayAfter(consecutiveErrors);
  lastDelayMs = delay;
  try { going.schedule(() -> tick(pacing, onTouched), delay, MILLISECONDS); }
  catch (RejectedExecutionException stopping) { /* 正在关 */ }
}
```

`HookPullPacing.delayAfter(n)`：从 `periodMs` 起，每失败一次翻倍到 `ceilingMs`（写成循环而不是
`1L << n`，避免大 n 溢出成负延迟）；`jitterRatio > 0` 时再加 `base × ratio × draw(0..1)`——**只加
不减**，所以抖动不会把配置的周期缩短。`ceilingMs` 被抬到不小于 `periodMs`（配反了也不能缩短
周期），`periodMs` 下限 1ms（0 会让定时器空转）。

### 2.3 配置与默认值

`OpenIastPlugin.hookPacingOf(PluginContext)`：

| 键 | 默认 | 含义 |
|---|---|---|
| `hookSyncPeriodMs` | 30000 | 正常周期；`<=0` → 返回 `null`，只有启动时那一次拉取 |
| `hookSyncBackoffMaxMs` | = period | 退避上限；默认等于周期 ⇒ **不退避**，即旧行为 |
| `hookSyncJitterRatio` | 0 | 0..1，超出 clamp，非数字回退 0，NaN → 0 |

「不配任何新键 = 旧行为」不是嘴上说的：`HookPacingConfigTest` 走的是真实的
`PluginContext.getConfigLong` 默认方法路径，断言不配时 20 次连续失败都得到 30000、jitter 为 0。

## 3. 验证

- `mvn -o -q test -pl core -Dtest='*Hook*Test' -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0`
  → 退出码 0，**49 个用例全绿**：`ConsoleHookClientTest` 7、`ConsoleHookConnectionTest` 5、
  `ConsoleHookSyncTest` 24、`HookPullPacingTest` 8、`HookPacingConfigTest` 5。
- core 全量无回归：`mvn -o test -pl core …` → `Tests run: 141, Failures: 0, Errors: 0` +
  `BUILD SUCCESS`（本轮新增 22 个 hook 用例，原来是 119）。

**变异验证**（证明新用例能区分旧实现，不是「测试跟着实现写」）：

| 变异 | 被谁抓到 |
|---|---|
| 删掉 `drain(connection.getErrorStream())` | `ConsoleHookConnectionTest` 2 红：三次 503 → `expected: <1> but was: <3>`；失败后恢复那一组 `expected: <1> but was: <2>` |
| 删掉 `HookPullPacing` 的倍增循环 | `HookPullPacingTest` 3 红（`<2000> but was: <1000>` 等）+ `ConsoleHookSyncTest` 2 红（`three failures in a row earned a real wait, not the period: 20`） |

两次变异后都已从备份恢复并重跑全绿。

## 4. 未覆盖 / 交给后面任务

- **LB / 反向代理的空闲超时**：agent 与 console 之间的空闲连接可能被中间的（跟
  `X-Forwarded-*` 一起出现的）负载均衡器掐掉。JDK 池会在下一次请求时自动重连（第 1 节已实测），
  所以是「多一次 RTT」而不是失败；要量化并发下的表现需要真 LB，属于 T6 的容量/故障注入范围。
- **console 侧无缓存**（`AgentHookController` 每次 sync 都全表算 version）→ T5 的 Redis /
  容量测算。
