# IDOR 检测：模型调研与实现方案

## 一、问题

IDOR（Insecure Direct Object Reference，越权/ BOLA）**不是污点流**：攻击者本来就有权带
`id=123` 发请求，"id 来自请求"在几乎所有 App 里都正常。漏洞在于**缺失的对象级鉴权**——
用户 A 拿了用户 B 的对象 id 去访问，而服务端没校验这个对象是否属于 A。

所以"污点源→汇"的 IAST 范式对它基本不成立：任何参数都是"污点源"，任何查库都是"汇"，全都会
命中。**必须在污点之外引入"身份-资源"维度。**

## 二、调研结论：主流检测框架怎么做

### OWASP 的定位

- OWASP Top 10 2021 把 IDOR 归入 **A01: Broken Access Control**（第一大类），并区分
  **水平越权**（同权限用户互相越权访问对象，即 IDOR/BOLA）与 **垂直越权**（低权限触达高权限功能）。
- OWASP WSTG 的测试指引给出的手段：枚举接受标识符的端点 → 篡改 id（参数/路径/头、参数污染、
  路径穿越、GUID 可预测性）→ 观察是否越权成功。这是**黑盒**方法。
- OWASP 的预防手册反过来给了检测的"反面真相"：修复手段是**服务端对每个对象做属主校验**，或
  **间接引用映射/ HMAC 签名令牌**。→ 检测就是找"没做这个校验的对象访问"。

### DongTai（洞态）的做法：身份-资源绑定 + 跨请求比对

多份资料（官方文档、技术博客、issue）一致描述 DongTai 的越权检测**不是纯污点**，而是：

1. **请求身份识别**：从 Cookie/Session/Token/JWT 解析出"当前请求的身份"（用户 id / 角色）。
2. **资源追踪**：通过 agent hook 记录请求实际访问的资源键（DB 记录 id、缓存 key、文件路径等，
   典型是 SQL 的 `WHERE id = ?` 或返回对象的 id）。
3. **身份-资源绑定比对**：对每个资源记录"谁在访问它"；若**不同身份访问同一资源**（或某身份
   访问了不属于它的资源），标记为水平越权。
4. **垂直越权**：低权限身份能否触达高权限端点。

要点：**身份(identity) × 资源(resource) → 绑定(binding)，跨请求比对**；靠 agent hook 而非污点
传播；需要配置身份解析；缺少业务上下文时会有误报。

### 学术/商业的抽象（BOLA / object-level authorization）

API 安全界（如 OWASP API Security Top 10 的 **API1: BOLA**）把同一件事抽象成 "object-level
authorization"。自动化检测的抽象模型普遍是三种之一：

| 抽象 | 怎么判 | 适用 |
| --- | --- | --- |
| **身份-资源比对**（identity-resource correlation） | 同一资源被不同身份访问 → 越权 | IAST 可做（DongTai 的做法） |
| **差分重放**（differential replay，如 Burp Autorize） | 低权限会话重放高权限请求，比对响应差异 | DAST/黑盒，需要两套账号 |
| **缺失检查**（missing check / guard） | 对象访问前无任何鉴权调用 | IAST 轻量启发式，误报/漏报都多 |

## 三、我们该用哪种？——IAST 的合适选择

**IAST 的优势是进程内可见：能看到"哪个方法执行了鉴权""DAO 抓了哪个资源键""当前请求的会话身份"。**
这决定了 IAST 里最合适的是 **"身份-资源绑定 + 跨请求比对"，并用"缺失检查"作为廉价的快速信号**：

1. **身份**：从当前请求的会话/Cookie/Token/自定义头解析一个稳定的"身份键"（通常是 user id
   或 token 指纹）。IAST 能在请求线程里拿到它，无需重放。
2. **资源键**：在"对象访问"点（DAO 方法、SQL 参数、按 id 查的实体）采集**资源标识**
   （类型+id），形成 `resourceKey`。
3. **绑定**：维护 `resourceKey → 见过的身份集合` 的**跨请求**表（进程级、有界、可配 TTL）。
4. **判定**：
   - **水平越权（强信号）**：同一 `resourceKey` 在本进程内先后被**两个不同身份**访问 →
     报 IDOR。（和 DongTai 一致；这是"真实越权"的可靠证据。）
   - **缺失检查（弱信号/快速信号）**：访问对象时本请求**没有跑过 authorizer** → 报"疑似缺鉴权"
     （误报多，用低严重级 / 需配置开关）。
   - 两者可组合：有 authorizer 但**跨身份访问同一资源**仍报 → 说明鉴权逻辑有洞。
5. **作用在 IAST 上的落地**：全部是方法拦截（DAO/Service 的方法），不织 JDK 类，不碰字节码；
   与污点引擎无关，因此 **IDOR 应独立成模块**。

### 为什么不用差分重放

差分重放要"两套权限的会话"和"重放 HTTP"，这是 **DAST** 的能力，IAST 的进程内视角做不了跨会话
重放。IAST 的独有优势恰恰是"不用重放就能看到身份和资源"。

## 四、我们现有实现的差距

现在的实现（`IdorGuard` + `IdorInterceptor`）只有**"缺失检查"**这一种弱信号：authorizer 是否
跑过。它缺少：

- ❌ **身份提取**（没有任何 identity 概念）
- ❌ **资源键提取**（只看参数是不是 request 参数，不采集"访问了哪个对象"）
- ❌ **跨请求绑定比对**（这正是 DongTai 强信号的核心，我们完全没有）
- ❌ 垂直越权（本例不优先）

所以「IDOR 是否要单独增强、单独成模块」的答案是：**是**。它需要一套自己的"身份-资源"引擎，
与污点传播正交。

## 五、已落地的方案（`idor/` 模块，按 IAST 语义重构）

**为什么独立成模块**：IDOR 与污点传播正交——没有 source/sink 链、没有 taint 值、不需要字节码
（只用到和别的 interceptor 一样的方法拦截）。把它塞进 `core` 会腐蚀"传播引擎"的纯粹性。

**判定重构为 IAST 语义（核心）**：IDOR 本质就是污点流——**请求 taint 的 id 到达对象访问 sink
时，中间有没有被"净化"（鉴权校验）**。所以：

- `authorizers` 规则 → `AuthorizerInterceptor` 是**净化器**：它在校验方法里 `Taint.untaint(id 参数)`
  并清掉值追踪，把这个 id 的污点清掉（和 base 的 sanitizer 同一语义）。
- `idor` 规则 → `ObjectAccessInterceptor` 判定：**id 仍带请求污点就是漏洞**（`unsanitised-id`）；
  id 已被净化则不报。
- finding 的 source 就是 **`http.parameter:id`**——真实的污点入口。

**关键：按值追踪（`IdorValueTracker`）**。底座的污点挂在**对象身份**上：`Taint.tag(str,...)`
只标记那个 String，`Integer.parseInt(str)` 产生的新 Integer 上 `Taint.sources` 为空。但真实应用
几乎都会把请求 id 解析/转换（`parseInt`、`trim`、转 UUID）——对象身份断了，纯对象模型会**漏报**。
所以引擎额外维护一个 per-request 的"值指纹"表（`id 的字符串形式 → 源标签`）：请求入口记录每个
被 taint 的参数值，对象访问处按值比对。这样 `Integer.parseInt(rawId)` 到 DAO 也能被识别。
净化器同时清掉值表，所以"解析后的 id"也会因鉴权而干净。

这正是靶场 `open-iast-idor-bench` 的 `/order-parsed` 用例验证的：String 重载和 int 重载都报，
`/order-owned`（先鉴权）都不报。

模块组成：

- `IdentityResolver`：从请求属性 / `X-User-Id` 头 / 会话 Cookie / `Authorization`（指纹）解析身份
  （仅用于**可选的强信号** cross-identity，非主判定）。
- `RequestContext`：请求级身份 + 值表种子，servlet 入口重置。
- `IdorValueTracker`：per-request 值指纹（`id 字符串形式 → 源`），补对象身份断掉的转换场景。
- `ResourceRegistry`：有界 TTL 的 `resourceKey → 身份集合`，提供**可选** cross-identity 强信号。
- `ObjectAccessInterceptor`（主判定=污点未净化，对象+值双路；次=cross-identity）。
- `AuthorizerInterceptor`（净化器：清 id 污点 + 清值表）。
- `RequestEntryInterceptor`、`IdorEngine`、`IdorReporter` 接缝。

实测（独立靶场 `~/github/open-iast/open-iast-idor-bench`）：`/order?id=1` 报、`/order-parsed?id=1`（int
转换）**也报**、`/order-owned`（鉴权通过合法访问或越权 403）**都不报**。这就是"看 taint 输入
有没有被净化就到了 sink"。

## 六、局限（诚实记录）

- **资源键的正确性依赖规则命名**：必须是"按 id 访问对象"的方法；规则没覆盖的点看不到。
- **跨身份比对是进程级、有界的**：单实例内的比对；多实例部署需把绑定表外置（本轮不做，
  预留接口）。
- **垂直越权**不在本轮（需要角色/端点权限模型）。
- **误报**：同一资源被同一身份的正常多次访问不报；但"共享资源"（公开文章）被不同身份访问
  会误报——需在规则里标记"公共资源"或按 resourceKey 前缀排除。
