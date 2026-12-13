# 原始值压成"比特"后的传播（派生值）

## 问题

污点引擎要精确到切片，所以它天然挂在**对象 identity**上：`String`、`StringBuilder`、
`char[]` 都有地址，可以在地址旁记一段区间。但应用把请求数据交给 JVM 的**原始类型**时，
identity 消失了——`int`/`long`/`float`/`char`/`boolean` 是寄存器里的**值**，赋值、传参、
存数组全是复制一份比特，任何 identity 方案都无从挂起。

典型链路（`open-iast-taint-bench` 的 `Shapes.intRoundTrip`）：

```java
int n = raw.length() + 10086;   // raw 是请求参数；length() 返回 int；+ 又是 int
return "v" + n;                 // Java 9+ 编译成 invokedynamic makeConcatWithConstants
```

三跳都"值化"：

1. `String.length()` 不是源，也不在字符串传播链里——`n` 拿不到任何标记；
2. `raw.length() + 10086` 是一条 `IADD` 爆炸出的比特——即便 `length()` 标了，加法也不带；
3. `"v" + n` 是 `invokedynamic` 拼接，`TaintConcat.propagate` 只查**对象**标记，`Integer`
   装箱后没有地址可查。

任何一跳断，结果 `v11090` 就是干净字符串，SQL sink 不报。同类还有：

| 形状 | 例子 |
| --- | --- |
| 长度/偏移派生的数字 | `id + ":" + raw.length()`、`hash = raw.hashCode() & 0x7fffffff` |
| 逐字符编码 | `for (char c : raw.toCharArray()) sb.append(Integer.toHexString(c))` |
| 数组槽重建 | `char[] chars = new char[]{}; chars[i] = raw.charAt(i); new String(chars)` |
| 文本 reader 往返 | `readUTF()` / `readLine()` 返回一个由字节解码出的**新** `String` |
| 整数转浮点 | `float f = raw.length() + 0.5f; "v" + f` |

## 做法：与"解析数字"同构的值注册表

底座已经为 `Integer.parseInt(raw)` 做过一样的事（`TaintBridge.tagNumber`）：数字没有
identity，就在**当前请求 scope**里按"值"记"来源"。这一轮把这条思路扩成三块：

### 1. 派生注册表（`derived` / `derivedDecimals`）

`tagNumber` 记的是"这个值**就是**请求数据"（`parseInt` 的结果可作 sink 参数）；而
`raw.length() + 1` 的结果不是攻击者文本，只是**从**攻击者数据**派生**出来。两者不能混：

- `tagDerived(long, labels)` / `lookupDerived(long)`：整型派生；
- `tagDerivedDecimal(long bits, labels)` / `lookupDerivedDecimal(bits)`：浮点派生
  （`doubleToLongBits` 把位模式与整型空间分开）。

派生值**不进** `isTaintedNumber`——一个判"参数是不是数字"的 sink 不该把长度当参数。

### 2. 三条织入（都是"只前置调用、不改类形状"）

| 织入 | 文件 | 触发 |
| --- | --- | --- |
| `StringLengthAdvice` | `TaintAdvice` | `String.length()` → `propagateLength` |
| `DerivedArithmeticTransformer` | core/taint | 应用类每个 `IADD/ISUB/...`、`LADD/...`、`FADD/...`、`DADD/...` → `propagateDerived(D…)` |
| `ArrayStoreTransformer` | core/taint | 应用类每个 `castore/bastore` → `propagateElementWrite` |

数字"渲染回文本"的转发点**已经存在**（底座原先只差注册表）：

- `StringBuilder.append(int/long/float/double/boolean)`（`StringBuilderAppendPrimitiveAdvice`）；
- `Integer/Long/…toHexString/toOctalString/toBinaryString/toUnsignedString`（`WrapperToStringAdvice`）；
- `invokedynamic` concat（`TaintConcat.propagate` 里补了 `numberRanges`/`derivedRanges`/
  `derivedRangesDecimal` 三个通道）；
- 文本 reader：`BufferedReader.readLine()`、`DataInputStream.readUTF()`（`ReaderTransformer`）。

### 3. 开关与代价

两个应用类改写器**默认关闭**：

```
-Dweavergirl.taint.derivedArithmetic=true
-Dweavergirl.taint.arrayStore=true
```

理由：每条应用方法里的算术/数组写都加一次调用，普通 APM（只关心 trace）不应付这份成本；
IAST 需要"精确到值"时才付。织入器对每个站点**独立分配 scratch 槽**（底座 `ArithmeticWeaver`
的注释记过一次共享槽导致验证器把 int/long 合并成 `long_2nd` 的 `VerifyError`）。

## 验证（离线、可复现）

独立 JVM（不带任何产品插件）即可证明链路：

```bash
javac -cp weaver-girl-api.jar Derived.java
java -Dweavergirl.taint.derivedArithmetic=true \
     -Xbootclasspath/a:weaver-girl-api.jar \
     -javaagent:weaver-girl-agent.jar=taint=true \
     -cp . Derived
```

`Derived` 里 `static String go(String raw) { float n = raw.length() + 10086.5F; return "v" + n; }`
在打完这一轮补丁的 agent 上得到 `out=v10092.5 tainted=true`。

靶场（`open-iast-taint-bench`）对应用例由 NO_REPORT 变 REPORT：

```
al-int-round-trip        REPORT
al-long-round-trip       REPORT
al-float-round-trip      REPORT
al-hex-render            REPORT（Integer.toHexString）
al-data-stream           REPORT（readUTF）
al-line-reader           REPORT（readLine）
pos-chararray-mid        REPORT（char[] 槽重建）
al-int-clean             NO_REPORT（常量对照，仍不报）
```

## 取舍与已知边界

- **按值而非按 identity**：两个请求内**等值**的派生数字共享一个桶（与 `tagNumber` 同样的
  取舍）。一个请求内 `n` 与 `n+0` 无法区分——这是"跟随原始值"的固有成本。
- **同请求内的等值串扰**：靶场的驱动对每条用例都发一个 `S=<payload>` 参数。跑
  `al-int-clean`（常量 `"10086"` → `5 + 10086 = 10091`）时，`S=10086` 本身也是有来源的参数，
  它的 `length()` 是 5，`5 + 10086` 也恰好是 10091——于是常量用例读到了一个属于 `S` 的派生值。
  这不是功能缺陷，而是"值相等即视为同一来源"的下限：真实应用里两个参数算到同一个数字同样
  无法区分（与底座 `tagNumber` 的取舍一致）。**独立请求、无同值参数时不报**（已在独立 JVM
  与只发用例自身参数的请求上验证）。
- **浮点是双键**：`float` 经 `i2f` 从整数来、经 `f2d` 变宽，位模式会变；查询先按整型/双精度
  键试，再按 float 原始位模式试，命中任一即算派生。判定用 `floatToRawIntBits`：`floatToIntBits`
  在 NaN 上会归一化位模式，且它本身是位运算实现，会被算术织入改写（踩过一次）。
- **不把派生值当"请求文本"**：派生只用于"后续渲染还连着源"，不用于"这个数字本身可注入"。
  判 `sql` 的 sink 拿到 `raw.length()` 时不应报，这一点由分离的注册表保证。
- **未覆盖**：布尔由**常量分支**决定时（`flag ? "true" : "false"` 且两臂都是字面量）引擎
  正确不报——值完全来自常量，靶场该用例的 `expect=REPORT` 属于口径问题。
- 全值/切片精度：数字无切片，渲染窗口是"整段参数文本"，对 `sink` 的区间检查表现为整值命中，
  这是可接受的过近似（不会漏，只是不精确到数字内部的子串）。
- **`arrayStore` 必须指名包**（`-Dweavergirl.taint.arrayStorePackages=com.example.app`）。
  全应用织入会让某个库的热循环重新编译，实测在高压下以
  `StackTraceElement.initStackTraceElements` 的原生 SIGSEGV 收场；指名包后稳定。
- **采样**：以上所有数字都在 `adaptiveSampling: false` 下测得。默认的自适应采样在负载高时
  会把 hook 采样掉（实测从 rate 1 升到 50），断言型基准必须关闭，否则测的是采样率。
