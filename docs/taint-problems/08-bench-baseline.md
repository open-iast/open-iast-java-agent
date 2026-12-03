# 污点传播引擎评测：taint bench 基线

> 靶场：`~/github/open-iast/open-iast-taint-bench`（1850 个 case，`drive-cases.py` 逐 case 回放，
> 对比 `expect`（正确引擎应报）与实测 `actual`）。评测指标：COVERED / GAP（漏报）/ INACCURACY（误报）。

## 一、基线（改动前，2026-12-04 首次实跑）

| 指标 | 数量 |
| --- | --- |
| cases | 1850 |
| COVERED（与正确引擎一致） | 1644 |
| GAP（漏报） | 199 |
| INACCURACY（误报） | 7 |

### GAP 画像（199 个按类别）

| 缺失形态 | 数量 | 原因 |
| --- | --- | --- |
| `intern` | 19 | `String.intern()` 是 **JDK native**，ByteBuddy 无法 advice |
| `ctorString` | 19 | `new String(String)` 构造无 advice |
| `ctorBuffer` | 19 | `new String(StringBuffer)` 同 |
| `ctorBuilder` | 19 | `new String(StringBuilder)` 委托包私有构造，advice 不可命名 |
| `ctorCodepoint` | 19 | `new String(int[])`，元素是 int，设计上不带污点 |
| `toString` | 19 | 各类 `toString()` |
| `builderSubstring` | 19 | `StringBuilder.substring` 无 advice |
| `builderGetChars` | 19 | `StringBuilder.getChars` 无 advice |
| `base64Decode` | 19 | Base64 解码无 advice |
| `builderReverse` | 4 | 复合形态 |

## 二、本轮改进（底座 taint advice，分支 `feat/taint-scope-id` 提交 `3bbc27fe`）

新增 4 个 advice + 2 处注册：

| 修复 | 覆盖的 GAP |
| --- | --- |
| `StringCharSequenceConstructorAdvice`（`String(String/StringBuilder/StringBuffer/CharSequence)`） | `ctorString`、`ctorBuffer`（部分） |
| `StringCodePointConstructorAdvice`（`String(int[])`） | `ctorCodepoint`（若 int[] 已被标） |
| `CharSequenceContainerConstructorAdvice`（`StringBuilder/StringBuffer` 构造） | builder 构造链 |
| `StringBuilderSubstringAdvice`（`StringBuilder.substring`） | `builderSubstring` |
| `intern` 注册（`StringDerivedAdvice`） | `intern`（**但 native 限制，未生效**） |

### 验证（抽测）

| case | 改前 | 改后 |
| --- | --- | --- |
| `str-ctor-string` | GAP | **PASS** |
| `str-ctor-buffer` | GAP | **PASS** |
| `sb-substring` | GAP | **PASS** |
| `mx-substring-sql` | — | **PASS** |
| `mx-ctorBuffer-sql` | GAP | **PASS** |
| `str-ctor-builder` | GAP | 仍 GAP（JDK 委托限制） |
| `str-intern` | GAP | 仍 GAP（native） |

## 三、明确无法解决的 GAP（平台限制，诚实记录）

1. **`String.intern()`**：JDK `native` 方法，ByteBuddy 无法织入 advice。所有 agent 同样的限制。
2. **`new String(StringBuilder)`**：Java 21 的 `String(StringBuilder)` 委托给包私有
   `String(AbstractStringBuilder, Void)`，advice 不能命名包私有类型；外层构造的 taint 在委托链里丢失。
3. **`new String(int[])`**：int[] 的元素是基本类型数字，底座设计上不给数字打污点（`isAllowTaintType`
   排除 Integer/Long 等），因此 codepoints 路径天然不带污点。这是**有意的取舍**（数字注入面小）。

## 四、后续可做的（不影响本次结论）

- `builderGetChars`：`StringBuilder.getChars`（Java 9+）可加 advice。
- `base64Decode`：`java.util.Base64.Decoder.decode` 结果整值重标。
- `toString` 泛化：`Object.toString` 的污点需要对象本身已标。
