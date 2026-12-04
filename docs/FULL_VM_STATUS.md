# 全量字节码 VM —— 实现现状与接续点

## 目标

对任意 `.py` 做**全量**虚拟化（覆盖率 100%），支持 CPython 3.9 与 3.13，
Python 层可独立调用，后续可把解释器下沉到 `.so`（Android arm64）。

## 模块

| 模块 | 作用 |
|---|---|
| `pyobfuscator/vm/opcodes.py` | 双版本操作码语义表（`block` / `table` 两种异常形态） |
| `pyobfuscator/vm/encoder.py` | CPython code object → 帧记录（指令、常量、名字、闭包、异常表） |
| `pyobfuscator/vm/isa.py` | 随机指令编号空间：`instruction_ids()` / `selector_table()` |
| `pyobfuscator/vm/handlers.py` | 处理器表（每条指令一个分支 + 二元算子共享分支） |
| `pyobfuscator/vm/builder.py` | 生成自包含运行时（帧引擎 + 分派链 + 助手 + 载荷加密） |
| `pyobfuscator/vm/transform.py` | `obfuscate_source()` API 与覆盖率度量 |
| `pyobfuscator/vm/runtime_abi.py` | **载荷 ABI 契约**（见下） |
| `tools/vm_obfuscate.py` | 独立 CLI（字节码虚拟化） |
| `tools/flatten_obfuscate.py` | 独立 CLI（只跑控制流平坦化） |

## 验证状态

差分矩阵 `<PROJECT_ROOT>\vm_matrix.py`（17 个语义用例，与原生 CPython 逐字节对照）：

```
CPython 3.13 : 17/17 通过
CPython 3.9  : 17/17 通过
```

覆盖：模块顶层、函数、嵌套函数与闭包、类与方法、推导式、生成器、
`try/except/finally`（含异常传播）、`with`、`import`、循环与 `break/else`、
注解、调用链。

CLI（两个版本都实测，产物自包含、不依赖本包）：

```powershell
python tools/vm_obfuscate.py examples/pure_vm_demo.py -o out.py           # selective
python tools/vm_obfuscate.py examples/pure_vm_demo.py -o out.py --vm-scope all
python tools/vm_obfuscate.py examples/pure_vm_demo.py --report-only
```

两个版本的全量构建实测：

```
3.13 : coverage 4/4 code objects (FULL), handlers=34, instructions=118 → vm-demo 95 -8 8
3.9  : coverage 4/4 code objects (FULL), handlers=28, instructions=125 → vm-demo 95 -8 8
```

差分语料 `<PROJECT_ROOT>\vm_corpus.py`（`examples/` + `test/` 全量文件）：
**22 通过 / 9 失败 / 1 跳过**。失败中多数是 harness 层问题（需要
`sys.argv`/`__file__`/`cwd` 注入，或依赖语料里不存在的相邻文件），已确认的
真实缺陷记在下面的"已知缺口"。

## 载荷 ABI（`runtime_abi.py`）

`RUNTIME_ABI_VERSION = 2`。编码器写入、运行时校验，**独立解释器按同一契约实现即可**
（这正是后续下沉 `.so` 的接口）。版本 2 相对 1 的变化：

- `CALL` 增加**调用种类**操作数：`0` 无标记、`1` `PUSH_NULL`、`2` 显式 `LOAD_ATTR`、
  `3` 方法调用。因为 CPython 3.12+ 把普通调用与属性调用编码得完全一样，只有来源能
  区分是否要绑定 owner。
- 常量池改为**按槽位存放原值**；仅 JSON 装不下的值用 `{'__const__': ...}` 编码。
- 帧记录新增 `skip`（引擎要跳过的指令槽）与 `__vm_defaults__`。

## 本轮修掉的缺陷（全部有明确根因）

### 编码器

1. **`LOAD_ATTR` 调用标志位解错** —— 3.13 把"立即调用"标志从 bit 0 移到 bit 4
   （名字域从 8 位扩到 12 位）。原硬编码 `arg >> 1` / `arg & 1`，导致
   `type(1).__name__` 这类嵌套调用丢掉 NULL 标记。现由 `_split_attr_argument()`
   用 `dis` 解析出的名字反推位宽，自校验。
2. **`_null_pushed` 扫过不可达指令** —— 3.12+ 合并 `if/else` 块时不可达代码仍在
   指令流里。现按表达式区域内卷扫描 + 栈深度交叉校验（`_lowest_stack`）。
   顺带修掉 `_lowest_stack` 自身的一个死循环式实现（永远返回 0，把所有标记都否掉）。
3. **`LOAD_GLOBAL` 带调用标志时未被识别为标记来源** —— 它的 NULL 标记被当成别的
   东西留在栈上，之后被当作参数读走。
4. **`LOAD_ATTR` 被调用时不压 NULL** —— 3.12+ 无论是否立即调用都压 `NULL|self`。
5. **局部变量槽位用 `co_varnames` 校验** —— 局部操作数的槽位覆盖
   `co_varnames + co_cellvars + co_freevars`（3.11 起 `co_localsplusnames` 已移除，
   这是它的官方重建方式）。类体里 `LOAD_FAST 0` 取的是 `__class__` cell。
6. **常量按下标存放** —— 原来按对象 identity 反查 `co_consts`，但小整数/短字符串在
   code object 之间是共享的，会命中别的帧的池子。操作数本身就是下标，无需反查。
7. **跳转目标解析** —— `argval` 可能指向被过滤掉的指令（cache 槽）；现按"下一个
   保留的边界"对齐。
8. **常量编码** —— `bytes`/`complex` 等 JSON 装不下的值加 `__const__` 编码；
   元组保持 CPython 的存储顺序（`BUILD_TUPLE` 是弹栈构建，故为逆序）。

### 运行时

9. **虚拟化函数没有真实签名** —— 原来所有 VM 函数共用一个 `*args, **kwargs`
   蹦床，`co_argcount` 为 0：`type.__call__` 校验失败、`function.__get__` 无法绑定
   `self`。现按帧记录重建签名（`_vm_trampoline_shape`），参数名一律用占位符
   （推导式的隐式 `.0` 不是合法参数名），运行时句柄放进 `__kwdefaults__`。
10. **`types.MethodType` 的属性透传** —— `getattr(bound, '__vm_code__')` 会透传到
    `__func__`，把绑定方法误判成 VM 函数本身、丢掉 `self`。
11. **方法绑定判据** —— 见 ABI 版本 2 的调用种类。
12. **类体拿不到命名空间** —— CPython 3.13 调用类体时**一个参数都不传**，
    命名空间只是真实帧的 locals 映射；**3.9 更彻底**：`__build_class__` 直接
    `PyEval_EvalCodeEx`，连函数对象都不看，`__defaults__`/`__kwdefaults__` 一律不生效。
    故替身现在**无参数**，改由自己的模块 globals 找到目标体（`__vm_bodies__[n]`）。
13. **`__classcell__`** —— VM 自己造并放进命名空间，`_vm_build_class` 再把类写回 cell。
14. **生成器不是真挂起** —— 引擎循环本身是挂起点（`_vm_exec_gen` +
    `frame.yielded`/`frame.suspended`）；跳过编译器脚手架
    `RETURN_GENERATOR` 及其 `POP_TOP`（`_FrameBuilder._dropped`，用同长占位保持
    跳转/异常表对齐）。
15. **`_vm_exec` 不检查 yield 通道** —— 一次跑到底，生成器只交回最后一个值。
16. **`LOAD_CLOSURE` 是表达式语句** —— 它的 cell 被丢掉，闭包捕获的参数恒为空。
17. **`_vm_cell` 把 cell 写回命名空间** —— 覆盖了同名参数的**值**（3.9 里
    `MAKE_CELL` 在参数绑定之后运行），使 `LOAD_FAST` 读到 cell。
18. **`_vm_bind` 的 `.0`** —— `inspect` 会把 `.0` 规范化成 `implicit0`，
    绑定结果的名字对不上帧里的 `LOAD_FAST`。
19. **异常处理形态差异**（两种形态各自的栈布局都实测确定）：
    - table（3.11+）：`PUSH_EXC_INFO` 输入是**两份**异常，替换下面那份为旧状态；
      `POP_EXCEPT` 消费栈上的异常。
    - block（3.9）：`_vm_raise` 要压**五份**异常（匹配、绑定、绑定的 `POP_TOP`、
      `ROT_FOUR`、`POP_EXCEPT`）；`POP_EXCEPT` 在清理路径上栈顶可能是结果值，
      只丢异常或空状态。
    - `FOR_ITER` 耗尽：3.12+ 压 `None` 哨兵（`END_FOR` 消费）；3.9 直接丢掉迭代器，
      否则推导式会返回 `None`。
    - `RERAISE` 空栈/单 `None` 回落为帧的正常返回。
20. **`MAKE_FUNCTION` 双形态** —— 3.9 栈上是 `[descriptor, name]`（名字在上），
    3.11+ 只有 descriptor。
21. **`KW_NAMES` 双重解码** —— 常量改为按槽位后仍走老路径。
22. **`_vm_name` 解析顺序** —— 模块帧的 locals 就是 globals。
23. **`transform.py` 硬编码 ABI 号** —— 改成引用 `RUNTIME_ABI_VERSION`。
24. **`Path.write_text(newline=...)` 在 3.9 不存在** —— CLI 改显式 `open`。

## 强度层现状

已具备：

- 每次构建随机化指令编号（`isa.instruction_ids` / `selector_table` 为逆置换）
- 载荷 XOR 滚动掩码 + zlib + blake2s 完整性校验
- ABI / 版本双校验；载荷中不出现可读指令名（已实测）

尚未实现（下一轮）：

- 滚动密钥（每次取指换密钥）
- 句柄克隆（同一指令多份等价实现）
- 超算子 / MBA 混淆
- 分片分派（把 `if` 链拆成多表 + 二次间接）

## 解释器可插拔（`.so` 迁移）

`runtime_abi.py` 是契约来源；载荷是数据格式而非 pickle。C 实现只需：

1. 校验 `payload['abi'] == RUNTIME_ABI_VERSION` 与 `payload['version']`；
2. 实现 `handlers.py` 的处理词语义（每条指令一格）；
3. 用 `selector_table` 把存储 id 映射回处理词槽位。

生成器 / 异常形态的栈布局要求见上文第 19 条，那是迁移时最容易踩的坑。

## 本轮修复（调用几何与关键字参数）

调用指令的操作数是 `[kind, below, marker, extra]`。**`below` 是布局选择器**，
不是"标记在下方"的布尔值：运行时把它当作 `slot` 传给 `_vm_frame_slot`
（`0` 无槽位、`1` 有标记、`2` count 不含可调用对象）。字段名保留是为了 ABI 兼容，
真正的语义见 `handlers.py` 的 `_vm_frame_slot` 文档。

实测确定的布局：

| 形态 | 栈（底→顶） | count | 可调用对象 | slot |
|---|---|---|---|---|
| `f()` | `[f, NULL]` | 0 | `len-args-2` = 0 | 1 |
| `f(5)` | `[f, NULL, 5]` | 1 | `len-args-2` = 0 | 1 |
| `@d def g` | `[d, g]` | 0 | `len-args-1` = 0 | 0 |
| `@d class C` | `[d, C]` | 0 | `len-args-1` = 0 | 0 |
| `K().m(3)` (3.12+) | `[NULL, m, 3]` | 1 | `len-args-2` = 0 | 1 |
| `f(5)` (3.9) | `[f, 5]` | 1 | `len-count-1` = 0 | 2 |
| `m(3)` (3.9 `CALL_METHOD`) | `[m, 3]` | 1 | `len-count-1` = 0 | 2 |
| `WITH_EXCEPT_START` | `[__exit__, e, …]` | 2 | 区域底部 | 0 |

本轮除几何外的修复：

1. **`CALL_KW` 分派到错误函数** —— 处理词表把 `CALL_KW` 指到了 `_vm_call_op`
   而不是 `_vm_call_op_kw`，于是关键字实参被当成位置实参，`f(1, b=2)` 报
   "'int' object is not callable"。
2. **`CALL_KW` 的参数顺序** —— `extra`/`below` 与操作数顺序不一致，已在两个
   helper 中统一为 `[kind, below, marker, extra]`。
3. **蹦床对 `*args`/`**kwargs` 的转发** —— 原来把 `vm_varargs`/`vm_varkwargs`
   当普通值传进参数元组，等于把关键字分隔符本身当成第一个位置实参；
   `def f(a, *, b)` 与 `def f(a, **kw)` 因此收到 `None`。现按调用表达式生成，
   位置与关键字分别转发，`**` 带尾逗号（`(**d)` 是语法错误）。
4. **`__kwdefaults__` 覆盖关键字默认值** —— 蹦床把三个运行时槽放进
   `__kwdefaults__` 时整个替换了字典，源函数的关键字默认值全部丢失。
5. **参数默认值未进入签名** —— `inspect.Signature.bind` 会先做元数校验，
   默认值必须在签名里才不会把合法的省略调用判成缺参；且默认值只能落在
   **尾部连续**的位置上（否则 `inspect` 报 "non-default argument follows
   default argument"）。
6. **`__defaults__` 补齐成 `(None,)*n`** —— 会让每个前置参数看起来都可选，
   CPython 于是把正确元数的调用判成 "too many positional arguments"。
7. **`*args`/`**kwargs` 的名字** —— 签名里写成固定的 `args`/`kwargs`，
   而帧用 `co_varnames` 里的真实名字查找，导致 `**kw` 未绑定。
8. **绑定方法吞掉关键字实参** —— `LOAD_ATTR` 已经绑定过的方法再走一次
   `_vm_call`，`method` 分支要求 `isinstance(target, _Function)` 而绑定方法
   是 `types.MethodType`，于是落到 `MethodType.__call__`（普通字节码），
   绕开 `_vm_invoke`，`**kwargs` 丢失。现识别 `MethodType` 并直接调用其
   `__func__` 且把实例前置。
9. **`LOAD_METHOD` 处理词绕开标记** —— 它直接 `getattr` 而不压 `NULL`，
   与 3.12+ `LOAD_ATTR` 的行为不一致；现统一走 `_vm_load_attr`。
10. **`LOAD_ATTR` 的压栈顺序** —— 值在前、标记在后（`[attr, NULL]`），
    原来反了，使 `','.join(x)` 这类调用把标记当成可调用对象。
11. **`LOAD_ATTR` 始终带标记** —— 实测无论调用标志位是否置起，`LOAD_ATTR`
    都压 `NULL`；原先只有置起时才算标记，`typed.__name__` 这类形态因此错位。
12. **`_region_start` 对单操作数构造器多退一格** —— `BUILD_LIST`
   只消费一个值，多退一格会越过 `PUSH_NULL` 丢掉标记。
13. **`_null_confirmed` 深度启发式** —— 它对"两个及以上实参"的调用一律否掉标记，
   于是 `Type(a, b)` 这种最常见形态静默丢标记。`LOAD_GLOBAL` 的调用标志位本身
   就是权威依据，现直接采信。

## 已知缺口

- **异步生成器已支持**（本轮完成）：`async for`、`asend`、`athrow`、`aclose`
  都会驱动帧，`aclose` 会跑 `finally`；8/8 异步用例通过。
- **两个真实文件曾失败、现已修复**：`pure_python_maximum_demo.py`
  （协程被当成生成器）与 `pure_vm_demo_obf.py`（未决调用形态把标记当实参）。
  语料现在只剩 harness 层失败（缺相邻文件、`sys.path`）。
- **解释器可插拔只到契约 + 校验器层面**（ABI v7 + `tools/vm_abi_check.py`，
  3.13/3.9 产物都实测 CONFORMANT），原生 `.so` 未实现。
- 安卓 arm64 native 产物本轮未重新构建（改动都在 Python 层 VM）。

## 第 8 轮：极大强度 + 补 bug

### 补的 bug（都由差分门禁或自建证据测试逼出来）

1. **`GET_ANEXT` 吃掉了异步迭代器** —— 它 `pop` 了迭代器再压 `__anext__()`，
   而 `async for` 的下一轮还要用同一个迭代器；结果每个 `async for` 只跑一轮
   就在自己的异常处理器里 `IndexError`。正确语义是把 awaitable 压在迭代器**上面**。
2. **协程的步骤不能是 `async def`** —— 异步生成器的帧有两种挂起点：`await x`
   产出的是可等待对象让出的值（没有标记），真正的 `yield x` 由
   `ASYNC_GEN_WRAP` 标记。`async def` 里不能写 `yield`，所以步骤要用
   `types.coroutine` 包一个**生成器**，把前者交给事件循环、把后者交给调用方。
3. **`ASYNC_GEN_WRAP` 之前被当成未实现** —— 现在它压一个标记对象，驱动方据此
   区分"帧挂起了 await"和"帧真的 yield 了"。异步生成器因此从"构建期拒绝"
   变成完整支持。
4. **每帧 id 盐会撞车** —— 盐从 198 个取值里独立抽样，7 帧里就有两帧相同，
   于是"同一指令在不同帧不同号"的保证被破坏。改成洗牌后分配，互不相同。
5. **融合后的词表过期** —— `handler_keys` 在收集帧时生成，融合发生在其后，
   于是载荷声称的词表与自己的程序不一致（校验器和第二解释器会对不上号）。
   现在融合后补齐，并且只声明真正落地的融合组（重叠的候选会被邻居挤掉）。

### 新增强度层（见上表，全部有独立证据测试）

- 每帧指令编号加盐（同一指令在各帧不同号）；
- 分派表落盘 XOR 封装、装载期还原并**自检**（选择器必须是置换、分片必须解析成函数）；
- 每帧操作数掩码（递归 XOR，载荷里没有字面量的常量槽/名字索引/跳转目标/调用几何）；
- 载荷分段 + 诱饵段 + 乱序重组（顺序表是解压的前提）；
- 反分析守卫：检测到 `sys.settrace`/`sys.getprofile`/`sys.monitoring` 工具即拒绝运行
  （`--no-anti-trace` 可关闭，供确实需要 trace 的环境）；
- 句柄克隆从 2 种拼写扩到 **4 种**；超算子从 16 组扩到 **32 组并支持三连融合**。

### 本轮新增证据测试

```
test_hardening_evidence.py   加盐/掩码/封装/分段/词表 逐项取证
test_guard_evidence.py       正常运行 / traced 被拒 / 关掉守卫可跑 / 篡改分派表被捕获
probe_async.py               8 个异步语义用例（含异步生成器）
```

## 第 7 轮修复（续）

9. **未决的调用形态在运行期判定** —— 当两条控制流在同一个 `CALL` 汇合、且前向栈
   来源分析与反向扫描都无法判断"槽位里是 `NULL` 标记还是无标记形态的第一个实参"
   时，原实现按"无标记"处理，于是 `append(x)` 变成 `append(None, x)`。现在编码器
   发出 `slot=3`（未决），运行期读取该槽位的值：`None` 即标记，否则是无标记形态
   —— 该位置除标记外只可能是被装饰的可调用对象，永远不会是 `None`。
   `pure_vm_demo_obf.py`（产物再混淆，最容易触发汇合形态）由此通过。

## 第 7 轮修复

1. **`compile()` 继承了本模块的 `__future__` 标志** —— `transform.py` 里有
   `from __future__ import annotations`，于是**每个产物都被按 PEP 563 编译**，
   `def f(a: int)` 的 `__annotations__` 存的是字符串 `'int'` 而不是类型。
   `compile(..., dont_inherit=True)`。
2. **`_ATTR_SPLIT_CACHE` 只按操作数缓存** —— 拆分结果依赖该 code object 的名字池，
   于是同进程里**先构建的文件会把答案钉死**给后面的文件：同一份源码两次混淆结果
   不同，`super()` 只在某些构建里失败。缓存键改为 `(operand, 名字池长度, 名字)`。
3. **协程被当成生成器** —— `asyncio` 拒绝裸生成器（"a coroutine was expected"）；
   现在协程帧包一层实现 `send`/`throw`/`close`/`__await__` 的对象。
4. **协程/异步生成器的序言 `POP_TOP` 未被丢弃** —— `_dropped()` 只判断
   `CO_GENERATOR`，协程体第一条指令就在空栈上 `POP_TOP`。
5. **`g.close()` 不执行 `finally`** —— 关闭/`throw` 的异常落在**挂起点**上，
   必须投递进帧（走它自己的异常表），而不是让驱动循环直接解开。
6. **`END_SEND` 是空操作、`SEND` 的跳转条件写反了** —— `yield from` 在子迭代器
   耗尽后不跳 `END_SEND`，下一轮 `SEND` 读空栈。
7. **超算子的两半必须共享 `ops` 命名空间** —— `_vm_load_attr(frame, int(ops[0]),
   ops)` 把整个 `ops` 当值传递，只改写 `ops[` 会让它读到融合后的 `[甲, 乙]`；
   改为整词替换，并保留处理器体的相对缩进（`COPY` 的嵌套 `raise` 曾被压平）。
8. **`intrinsic_operand` 引用了不存在的 `self.code`** —— 拒绝未实现 intrinsic 的
   路径本身会崩，报成 `AttributeError` 而不是可读的构建错误。

## 验证方法（每轮必跑）

新增 `<PROJECT_ROOT>\vm_ops.py`：**按操作码族逐一对照**的差分语料（72 例，每个
只练一类算子/语句），它立刻暴露出大文件里"碰巧没用到"的缺陷。

1. **`STORE_SUBSCR` / `STORE_SLICE` 弹栈顺序反了** —— `TOS1[TOS] = TOS2` 的第二个
   弹栈才是容器，原实现把第三个弹栈当容器，等于执行 `value[key] = container`；
   `d[k] = v` 会静默写坏数据。
2. **`BUILD_SLICE` 少弹一个值** —— `xs[1:3]` 的 `stop` 留在栈上，后面的
   `DELETE_SUBSCR` 把 `stop` 当容器（`del 1[3]`）。
3. **`CALL_INTRINSIC_1/2` 被当成空操作** —— `+x` 在 3.13 编译成
   `CALL_INTRINSIC_1 5`，原实现用一张写错的表把 5 映射到 `isawaitable`，
   于是 `+5` 得到 `False`。现在载荷携带**稳定槽位**（`INTRINSIC_1_NAMES`），
   编码器按运行解释器自己的名字表翻译，未实现的名字在**构建期拒绝**。
4. **`_vm_bind` 组装签名时按 varnames 顺序** —— `def f(a, *rest, c=3)` 会生成
   "keyword-only 在 variadic 之前" 的非法签名，每次调用都失败。现按
   位置参数 → `*args` → 关键字-only → `**kwargs` 组装。
5. **变长参数未物化** —— `inspect.bind` 不会补出空的 `*args`/`**kwargs`，
   帧读它们时 `UnboundLocalError`；改用 `apply_defaults()`。
6. **蹦床丢弃调用方的关键字实参** —— 转发体用运行时槽 `vm_kwargs`（默认空元组）
   当开关，普通 Python 调用（`type.__call__` → `__init__`、描述符、
   `sorted(key=...)`）因此把实参全丢掉。
7. **绑定方法的关键字** —— `MethodType.__call__` 走的是普通字节码，
   `Outer().inner.go(a=1)` 因此进了蹦床并丢掉关键字；已在 `_vm_call` 顶部
   无条件解包虚拟化方法。
8. **调用布局改由前向栈来源分析决定** —— 新增 `_stack_provenance()`：沿控制流
   图模拟操作数栈，给每个活跃槽位打上"谁压的、是不是 `NULL` 标记"的标签。
   原来的反向扫描遇到 `print('OUT', 'big' if a > 3 else 'small')` 这种
   标记与调用之间夹着跳转的形态，会把标记当成第一个实参（输出 `None OUT big`）。
9. **`CALL_KW` 的 names 元组** —— 它在实参之上，几何计算必须先扣掉，
   否则槽位错一格、标记又被当成实参。
10. **`LOAD_FAST` 的槽位空间** —— 3.11+ 用同一个槽位数组寻址 cell：
    建闭包时 `MAKE_CELL` 之后 `LOAD_FAST` 压的是**cell 本身**。原实现按
    `co_varnames` 解释操作数，凡是"被捕获的名字不是普通局部变量"的闭包
    （`nonlocal`、任何用 `super()` 的方法）都 `IndexError`。编码器现按名字
    解析槽位，未实现的形态在构建期拒绝。
11. **`LOAD_SUPER_ATTR` 操作数** —— 它和 `LOAD_ATTR` 一样把调用标志打包进
    操作数，原实现直接拿它索引 `names`，`super().method()` 全部 `IndexError`。
12. **`RAISE_VARARGS 0`（裸 `raise`）** —— 原来读 `sys.exc_info()`，而 VM 的异常
    是经 `_vm_raise` 路由的，解释器自身的"当前异常"始终为空；现由帧记录正在
    处理的异常。
13. **`LOAD_GLOBAL` 标记的标签顺序** —— 运行时先压值再压标记（`[global, NULL]`），
    来源分析里写反了，函数体内所有全局调用都被判成无标记形态。

## 强度层（目标项 3，已完成并加固）

| 机制 | 实现位置 | 证据 |
|---|---|---|
| 随机 ISA（指令编号每次构建重排） | `isa.py` | `test_strength_evidence.py` |
| 滚动密钥（32 字节分块、密钥由上一块明文折叠） | `strength.py` | 同上：分块链式传播、往返一致 |
| 句柄克隆（**4 种**等价拼写） | `strength.py::clone_body` | `test_strength.py` 逐 seed 打印四种拼写 |
| 分片分派（槽位→分片→函数 两级间接） | `handlers.py`/`builder.py` | 构建期一致性校验 + 全套差分 |
| 超算子（**32 组，含三连融合**） | `handlers.py::superop_body_source` / `encoder.py::_select_superops` | `test_superop_evidence.py` + `test_hardening_evidence.py` |
| **每帧指令编号加盐**（同一指令在各帧不同号） | `builder.py` `salt` / 运行期 `_vm_selector` | `test_hardening_evidence.py`：7/7 帧盐互异，撤销加盐后回到同一 id 空间 |
| **分派表落盘加密 + 装载期还原** | `builder.py` `_seal` / `_vm_unseal` | 同上：静态常量不是真表，异或 `_VM_SEAL` 后逐项相等 |
| **操作数加密**（每帧一个掩码，递归异或） | `builder.py` `_seal_operands` / `_vm_ops` | 同上：235/235 条指令的操作数都被掩码 |
| **载荷分段 + 诱饵 + 乱序重组** | `builder.py` `_split_payload` / `_vm_payload_bytes` | 同上：4 段被引用 + 1 段诱饵，存储顺序被打乱 |
| **完整性自检**（选择器必须是置换、分片必须解析成函数） | `_vm_integrity()` | `test_guard_evidence.py`：篡改选择器后运行即报 integrity 失败 |
| **反分析**（拒绝在 tracer/profiler/monitoring 下运行） | `_vm_guard()` | 同上：装了 `sys.settrace` 即拒绝；`anti_trace=False` 可关闭 |
| **算子词表去名化**（`_VM_BINARY_IMPL` 变成按索引的表） | `builder.py::_binary_entries` / `handlers.slot_table` | `probe_opnames.py`：产物里不再出现 `BINARY_ADD`/`INPLACE_*` 等名字，算术结果不变 |
| **运行时自身去名化 + 去注释**（每次构建重新命名全部内部标识符，丢掉模板里的注释与 docstring） | `mangle.py` / `builder.py::build_runtime_source` 末段 | `test_mangle_evidence.py`：与"未混淆构建"逐名对比，内部绑定 358 个全部改名；换种子后绑定名无一重合；产物内无注释、无 docstring、无载荷明文 |

超算子只在"任何路径都无法从中间进入"的位置融合：后续槽位不能是跳转目标、
异常处理器入口或被跳过的槽位，且整组必须落在同一个异常表区间内（否则异常由哪
一部分抛出会让 `lasti` 选错处理器）。融合后第一槽执行整组、其余槽变成步过槽，
因此**所有程序索引、跳转目标和异常表区间都保持原义**。

三层结构加固（加盐 / 掩码 / 封装）都在**构建期**完成、**装载期**还原，
对差分门禁完全透明——这正是它们能同时满足"极大强度"和"语义不变"的原因。

## 第 9 轮：差分模糊测试找出的缺陷

新增 `<PROJECT_ROOT>\vm_fuzz.py`：按"模板 + 随机参数 + 随机包装"生成程序（模板覆盖
带关键字/星号的嵌套调用、推导式、生成器、`try/finally` 中的 `return`、`with`、
类装饰器与 `super()`、闭包 `nonlocal`、切片与增量赋值、`match`、异常族、f-string、
dunder 协议、函数内 import；包装层再把模板套进函数/类/`try`/嵌套函数），
原生与 VM 逐字节对比。**第一轮 60 个程序就有 15 个不一致**，共逼出 7 个真实缺陷：

1. **异常栈形状错误（最严重）** —— 表模式下 unwinder 必须只压**一份**异常，且
   `lasti` 在异常**下面**。原来压两份、且 `lasti` 在上面，于是 `PUSH_EXC_INFO`
   抓到的是 `lasti`、`WITH_EXCEPT_START` 找不到异常，而且每个处理器退出后都留下
   多余副本——典型症状是 `for` 循环下一轮把残留异常当成迭代器
   （`TypeError: 'ValueError' object is not an iterator`）。
2. **`WITH_EXCEPT_START` 是空操作** —— `with` 体抛异常时 `__exit__` 根本不被调用：
   上下文管理器看不到异常、也无法合法吞掉它；更糟的是残留栈"碰巧"走了吞掉分支，
   只检查"没崩"的测试会照样通过。现按"调用栈上第 4 个函数"实现。
3. **蹦床参数名用 `vm_pN`** —— 虚拟化函数被 CPython 侧调用时（`type.__call__` →
   `__init__`、描述符、`sorted(key=...)`）关键字是按**名字**传的；占位名让
   `Ctx('c', swallow=True)` 报 "unexpected keyword argument"。现在只要名字是合法
   标识符且不与运行时槽冲突就沿用源参数名。
4. **生成器序言的 `POP_TOP` 不总在第一条** —— 带自由变量的生成器以
   `COPY_FREE_VARS` 开头，`POP_TOP` 退到第二条并在空栈上弹栈：
   **所有"闭包 + 生成器"组合都挂**。现在从原始指令流里定位
   `RETURN_GENERATOR` 之后的那个 `POP_TOP`。
5. **`MATCH_KEYS` 弹栈顺序反了** —— 键元组在**上**、subject 在下；原来反着取，
   于是映射模式拿 subject 去索引键元组（`tuple indices must be integers`）。
6. **`MATCH_SEQUENCE` 把 `str` 当序列** —— CPython 明确排除 `str`/`bytes`/
   `bytearray`；不排除时 `case [x, y]` 会匹配字符串并解包成字符，静默走错分支。
7. **`MATCH_CLASS` 不用 `__match_args__`、且多压一个标记** —— 位置子模式必须由
   `__match_args__` 取名（缺失要抛 `TypeError`），并且要把 subject 重新压回
   （`case str() as s` 绑定的就是 subject）；多压标记会让绑定拿到 `None`。

这些用例已固化进 `vm_ops.py`（`with_exception_exit`、`match_patterns`、
`match_missing_key`、`generator_with_closure`、`reraise_then_loop`、
`class_keyword_construction`），操作码族套件因此从 77 增到 **83** 例。

模糊测试模板随后扩到 22 个（新增 async 协程/异步生成器、生成器 `throw`/`close`、
元类与 `__init_subclass__`/`__set_name__`、算子协议、`except*`、推导式闭包、
`del`/`global`），又逼出第 8 个真实缺陷：

8. **类创建没有复现 `type.__new__` 对命名空间做的事** —— 虚拟化类体把成员交给
   运行时、在 `type(...)` 返回**之后**才 `setattr` 安装，于是 CPython 那三件
   基于命名空间的事全都没发生：`__init_subclass__`/`__class_getitem__` 没有被隐式
   包成 `classmethod`（结果是每个子类创建都死在
   `Base.__init_subclass__() missing 1 required positional argument: 'cls'`）、
   描述符的 `__set_name__` 从不调用、父类钩子看到的是**空类**。现在按
   `type.__new__` 的顺序补齐：安装成员 → 隐式 classmethod 包装 → `__set_name__`
   → 在成员齐备之后调用父类钩子（期间把基类钩子临时替换为占位，保证只跑一次）。

回归用例：`class_hooks`、`class_getitem`（操作码族套件 85 例）。

### 模糊测试规模与剩余边界

跑过的规模：种子 1–5 各 60–120 例、种子 11–15 各 120 例，**累计 1000+ 个随机程序**；
除下面这个已知边界外全部与原生逐字节一致。剩余的"失败"只有一类：

- **`except*`（异常组）已在第 10 轮实现并全绿**（13/13 差分，见下节）。此前的构建期
  拒绝已撤销；`INTRINSIC_PREP_RERAISE_STAR` 的语义是**实测**出来的，不是猜的。
  其余 intrinsic（`STOPITERATION_ERROR`/`UNARY_POSITIVE`/`LIST_TO_TUPLE`/
  `ASYNC_GEN_WRAP`）都保持实现。

## 第 10 轮：`except*` 实测语义 + 运行时去名化

### 10.1 `except*` / `PREP_RERAISE_STAR`：靠测量而不是猜

之前 `INTRINSIC_PREP_RERAISE_STAR` 走的是构建期拒绝。要落地就必须知道它到底算了
什么，于是写了 `probe_star_ops2.py`：直接**打印 intrinsic 的两个入参**，再对照原生
CPython 抛出的结果。13 个形态测下来，规则干净得意外：

* 累加表里每一项是"该子句体抛出的异常 / 该子句没匹配上的剩余部分 / 子句正常跑完
  的 `None`"；
* **只看这张表就够了**：去掉 `None`，空 → 不抛；恰好一个 → 原样抛出（`KeyError`
  还是 `KeyError`，异常组保留自己的 message 与嵌套）；多个 → 空 message 的组；
* 第二个操作数（原始异常）**在结果里从不出现**，实现里明确不用它。

之前的实现就是拿第二个操作数当"剩余部分"拼进结果，于是要么重复、要么分组错位。

### 10.2 运行时去名化（ABI 8）

在此之前，产物里的运行时**每个构建都一模一样**：同一批 `_vm_*` 名字、同一批注释、
同一批解释"这一层为什么这么做"的 docstring。读一个产物等于读懂所有产物，
搜一个 `_vm_unseal` 就能直接定位到关键部分。现在：

* 注释与 docstring 全部从产物中移除（它们留在构建器模板里，给维护者看）；
* 运行时**自己绑定的每个标识符**都按构建种子重新命名（实测 358 个/构建），
  ABI 声明的常量除外；
* 改名通过语法树完成，因此属性名、字符串、以及**不属于本模块的被调方关键字**
  一律不动；类体里的 `send`/`throw`/`close`/`asend`/`athrow`/`aclose` 也保留——
  `collections.abc` 是按名字**结构化**识别协程与异步生成器的；
* 载荷里出现过的字符串一律不用于生成新名字：虚拟化模块与运行时**共用同一份
  globals**，否则模块自己定义的名字会覆盖掉运行时助手。

ABI 8 的契约变化只有两处，而且都是**变强**：`_VM_SHARDS` 现在装的是分片函数本身
（不再是名字字符串），`_VM_SUPEROP_BODIES` 是融合体函数元组；检查器改成从语法树
解析这两张表，于是它校验的是"产物真正绑定的函数"（含参数个数 5），而不是
"文本里出现过某个名字"。另外新增声明入口 `_VM_RUN`：运行时的入口拼写是每次构建
变的，宿主（测试台、原生岛）需要一个稳定名字来驱动产物。

期间踩到的三个真实缺陷（都已修）：

1. **`collections.abc` 的结构化识别** —— `_vm_Coroutine.send/throw/close` 被改名后
   `asyncio` 直接拒绝：`ValueError: a coroutine was expected`。类体名字现在不改。
2. **`globals()` 按名字取值** —— 类体计数器原来是
   `getattr(globals(), '_VM_BODY_COUNTER', 0)`，改名后字符串永远找不到新绑定，
   计数器每次从 0 开始（类体注册表会互相覆盖）。现在模块级初始化。
3. **类体替身命名助手** —— 替身源码里的 `_vm_run_body` 是**字符串**拼出来的，
   改名后变成 `NameError`。现在从 `_vm_run_body.__name__` 取值，写进去的和查出来
   的必然一致。

（顺带修掉一个更早就存在的隐患：分片表原来以**名字字符串**发布再由
`globals().get` 解析，这在改名面前必然失效；现在直接绑函数对象。）

## 第 11 轮：真机验证 + 三个跨版本缺陷

### 11.1 安卓 arm64 真机（Pydroid 3 的 CPython 3.13.13）

产物（ABI 8、运行时去名化、分派形态随机、24 个不可达诱饵分支全开）在真机上跑通：

```
python      : 3.13.13 (main, May 12 2026, 00:20:28) [GCC 11.4.0]
machine     : aarch64
uname       : Linux-6.6.118-android15-8-...-aarch64-with-libc
executable  : /data/user/0/ru.iiec.pydroid3/files/aarch64-linux-android/bin/python
verdict     : ARTIFACT-OK
elapsed     : 0.20s
stdout_json : "vm-demo 95 -8 8\n"
```

`vm-demo 95 -8 8` 与 PC 上原生执行 `examples/pure_vm_demo.py` 的输出**逐字节相同**。
运行方式：`/sdcard/Download` 下放产物 + 一个自校验脚本，用 Pydroid 侧边栏的
Terminal（`python /sdcard/Download/dsh_verify.py`）执行；报告写在应用可写的三个路径
（应用外部目录 / 私有 HOME / Download）里，再用 adb 读回。测完已删除设备上的全部文件。

（顺带排除一个误判：`/sdcard/Download` 是**可写**的，早先"报告没生成"的原因不是
scoped storage，而是 Pydroid 编辑器里留着的**旧内存副本**——push 新文件后必须从
"最近打开"重新载入，否则 Run 跑的仍是旧代码。）

### 11.2 `MAKE_CELL` 让模拟栈失效 → 装饰器调用被判成"未定"（**两个版本都受影响**）

```python
class C:
    @property
    def n(self):
        return super().__class__.__name__      # 需要 __class__ cell
```

类体里带 `super()` 的方法要用闭包，于是类体开头多一条 `MAKE_CELL`。编码器的模拟栈把
`MAKE_CELL` 当成"弹一个压一个"（它其实**完全不动操作数栈**，3.11+ 的操作数是槽位号），
于是从这个类的第一条指令起模拟栈就不可描述，`CALL` 的几何只能退回反向扫描；而反向扫描
看不透"闭包构造 + `MAKE_FUNCTION` + `SET_FUNCTION_ATTRIBUTE`"这段，于是把装饰器调用编成
**未定**（`[5, 3, 0, 0]`）。运行时的"未定"分支又把槽位里的**被装饰函数**当成了被调方：

```
TypeError: n() takes an incompatible argument set:
           missing a required argument: 'self' (signature=(self), args=[], kwargs={})
```

两处都修了：

* `_push_pop` 里 `MAKE_CELL` 归零（并把 `COPY_FREE_VARS` 一起显式声明为无栈效应），
  模拟栈不再从类体第一条起失效 —— 现在这条 `CALL` 直接由模拟栈判出 `[0, 0, 0, 1]`；
* 运行时的"未定"分支：槽位非 `None` 时它是**被提升的实参**（装饰器形式），被调方在它
  **下面**，而不是它本身。原实现把它当被调方，正好在"装饰器 + 闭包"这个形态上翻车。

### 11.3 3.9 的 `YIELD_FROM` 之前根本没实现（`await` / `yield from` 全部构建期拒绝）

3.7 之前编译器会给 `YIELD_FROM` 一个"跳回自己"的操作数，3.8 起**没有操作数**了
（`arg is None`），但 `dis.hasjrel` 里还留着它。编码器按跳转处理 → `argval` 是 `None`
→ 每个协程帧构建期报 `jump target None of YIELD_FROM at offset N`。3.9 上的 async
从来没被验证过，所以一直没暴露。

现在 `YIELD_FROM` 是一个真正的处理器（`_vm_yield_from`）：弹出要发送的值，`send`/`next`
进子迭代器；没结束就把**自己的槽位**留给帧指针并把产出值交给驱动（引擎在恢复时会把
调用方送入的值压栈，正好等于 CPython "跳回自己"的效果）；`StopIteration` 时用返回值
替换子迭代器并继续下一条。

### 11.3b 3.9 async 从 1/8 到 8/8：另外四个缺陷

查 3.9 async 的过程中又逼出四个真实缺陷，全部修掉后 `probe_async.py` 在 3.9 上 8/8：

1. **`async for` 把协程当成迭代器** —— `_vm_yield_from` 先写成"值为 `None` 就走
   `next()`"，而本运行时的协程壳（`_vm_Coroutine`）**故意不实现 `__next__`**（CPython
   的原生协程同样如此：`next(coro)` 是 `TypeError`）。于是每次 `async for` 第一次
   `__anext__()` 就 `'_vm_Coroutine' object is not an iterator`。现在有 `send` 就
   `send(value)`（生成器/协程都走这条），只有真正的普通迭代器才走 `next()`。
2. **`SETUP_ASYNC_WITH` 被当成 `SETUP_WITH`** —— 前者根本不接触管理器：
   `BEFORE_ASYNC_WITH` 已经把 `__aexit__` 和 `await __aenter__()` 的结果压好，它只登记
   清理块。按 `SETUP_WITH` 处理会把"await 的结果"当管理器，随后清理路径对字符串调用
   `__exit__`：`'str' object has no attribute '__exit__'`。
3. **编码器模拟栈用了 CPython 的块占位模型** —— `dis` 给 `SETUP_FINALLY` 报 `+6`、
   `SETUP_ASYNC_WITH` 报 `+5`，那是"块在操作数栈上占位"的模型；本运行时把块放在
   `frame.blocks` 里，所以模拟栈必须按**自己的处理器**的实际栈效应推进，否则
   `SETUP_*` 之后的每条指令都被模拟得深了好几格，调用几何随之判错。现在有一张
   `_STACK_EFFECT_OVERRIDES` 明确列出这个差异。
4. **异步生成器分不清"yield"和"await 挂起"** —— 3.11+ 有 `ASYNC_GEN_WRAP` 标记
   `yield x`，3.9/3.10 两者编译成同一对指令。运行时报 `Task got bad yield: 1`：把
   `yield` 的值当成 await 挂起交给了事件循环。现在帧上记一个 `delegating` 标志
   （`YIELD_VALUE` 清、`YIELD_FROM` 置），异步生成器的步骤据此决定"这是 `__anext__`
   的返回值"还是"要继续往外挂起"。该回退**只在 3.11 以下生效**：3.11+ 的 `await` 也是
   经 `YIELD_VALUE` 挂起的（`SEND` 协议），无条件套用会把所有 await 的值直接交给调用方
   —— 这正是它第一次改完在 3.13 上引入的回归（`int + NoneType`），门禁当场抓到。

新增 5 条回归用例进 `vm_ops.py`：`super_zero_arg`、`super_in_classmethod`、
`super_classmethod_to_staticmethod`、`decorated_method_with_super`、`yield_from_delegate`
（操作码族差分 96 → **101/101**）。

CPython 的零参 `super()` 是从**调用帧**里取两样东西的：`__class__` 自由变量当 owner，
第一个局部变量当 receiver。虚拟化方法跑在引擎自己的帧里，这两样都不存在，于是 3.9/3.10/
3.11 上**任何**用零参 `super()` 的方法都直接 `RuntimeError`。3.12+ 因为常把
`super().attr` 编成 `LOAD_SUPER_ATTR`（运行时单独实现了）才看不出来。

现在 `_vm_call` 在"被调方确实是内置 `super` 且没有实参"时，用帧记录还原 CPython 会推出的
那两个实参（`__class__` 从 `freevars + cellvars` 的扁平闭包里取，receiver 用与其它局部
读取完全相同的 `_vm_local(frame, code, 0)`），错误信息仍交给 `super` 自己抛，因此与
CPython 一致。6 个 `super()` 形态（实例方法/类方法/静态方法/属性/显式两参）两个版本全绿。

新增 5 条回归用例进 `vm_ops.py`：`super_zero_arg`、`super_in_classmethod`、
`super_classmethod_to_staticmethod`、`decorated_method_with_super`、`yield_from_delegate`
（操作码族差分 96 → **101/101**）。

### 11.5 第 11 轮把 3.9 操作码族从 78/89 提到 85/87

3.9 的 `vm_ops` 之前**从来没跑完过**（旧门禁 3600 秒超时），所以下面这些缺陷一直没暴露。
`gate.py` 把单项超时提到 7200 秒后一次就暴露了 6 个，全部修掉：

| 缺陷 | 症状 | 原因 |
|---|---|---|
| `JUMP_IF_TRUE/FALSE_OR_POP` | `a or 2` 之类短路表达式**死循环** | body 写成 `frame.pc = target if stack[-1] else stack.pop()`：不跳的那条路径把 `pop()` 的**返回值**赋给了 pc（falsy 值就是 0），模块帧于是每次跳回 0 号槽重跑。3.12 已删除这两个 opcode，只有 ≤3.11 中招 |
| `ROT_THREE` | `x[i] += v` → `'int' object does not support item assignment` | 多目标赋值先算右值再**从左到右**赋值，写成 `stack[-1], stack[-2], stack[-3] = stack[-3], stack[-1], stack[-2]` 实际得到 `[b, c, a]`（转反了）。改成切片形式（CPython 自己的方向）；3.11+ 无此 opcode |
| `FORMAT_VALUE` 位标志 | `f'{n:03d}'` → `sequence item 1: expected str instance, int found` | 3.9 的 `dis` 把操作数解析成 `(conversion, have_spec)` **元组**，`_flags_int` 见"不是 int"就返回 0，转换与格式说明全丢 |
| `MAKE_FUNCTION` 弹出顺序 | `__kwdefaults__ must be set to a dict object` | 3.9/3.10 压栈顺序是 defaults→kwdefaults→annotations→closure，**弹出必须反着来**；原实现从 0x01 起弹，把闭包元组塞进了 `__kwdefaults__` |
| `SETUP_WITH` 的块层级 | `with` 体抛异常时清理路径把**异常对象**当 `__exit__` 调用 | 块层级记在压入 `__exit__`/`__enter__()` **之前**，unwinder 截断时把它们丢掉了；现在按 CPython 的层级（压完之后）记录，并让"取第 4 个位置的函数"在两种布局下都能找到 |
| `SETUP_ASYNC_WITH` | `'str' object has no attribute '__exit__'` | 见 11.3b |

**`ROT_FOUR` 的方向是"测"出来的，不是推出来的** —— 这一条值得单独记一笔：把
`ROT_THREE` 改成 CPython 的方向后，矩阵里的 `raise_propagate` 从 17/17 掉到 16/17
（`except` 子句里的 `return` 值取错了槽，`OUT 2 caught:negative` 变成 `OUT 2 negative`）。
把两个旋转的两种方向组合（4 种）各自构建、分别对"下标自增"和"异常传播"两组用例实测，
只有 **`ROT_THREE` 用 CPython 方向、`ROT_FOUR` 用相反方向**这一种组合全过：`ROT_FOUR`
转的是 3.9 `except` 协议里的异常状态，而本运行时的异常状态在操作数栈上**不是** CPython
的形状（见 `_vm_raise`，块模式压 5 份），所以补偿方向正好相反。差旅教训记在代码注释里，
免得下一个人"顺手修正"回去。

3.9 的这两个缺口在第 12 轮已经全部关掉，见下一节。

## 第 12 轮：两个门禁同时全绿 + 强度继续扩容

### 12.1 块模式异常副本：按**身份**回收，而不是按个数

`reraise_then_loop` 的失败根因终于量清楚了：unwinder 给处理器压 5 份异常副本，而**编译出的
处理器实际消耗几份取决于它的形状**（没有 `as` 绑定的少一份，`return` 经过 `ROT_FOUR` 的又
不同），所以"压固定份数 + `POP_EXCEPT` 弹固定份数"在 3.9 上必然有残留。残留的异常副本会在
同一帧后面的 `for` 循环里被当成迭代器：`'ValueError' object is not an iterator`。

修法是**识别**而不是**计数**：进入处理器时记下它是哪个异常对象，`POP_EXCEPT` 把栈顶所有
*就是这个对象*（`is` 比较）的副本全部弹掉，遇到别的东西（处理器自己压的结果）就停；若记下的
层级之上仍全是该对象，则截断回层级。这样"fall-through 型"处理器不留残留，"return 型"处理器
的结果也不会被误删（第一次尝试直接截断到层级，把结果删掉了，3.13/3.9 的矩阵当场各报一个失败
——`IndexError: pop from empty list`，据此改成上面这条规则）。

修完后：`reraise_then_loop` ✓、`async_exception` ✓、`raise_propagate` ✓、`with_*` ✓ 同时成立。

### 12.2 加盐断言：测试的 id 集合漏了融合占位

`test_hardening_evidence.py` 用 `payload['handler_keys']` 重建 id 空间，但**融合把组的尾部
槽位写成 `NOP` 占位**（并加进 `skip`），这些占位键是编码器写完键表之后才出现的。3.9 上融合
尾部正好是 `NOP`（3.13 的源码里本来就出现过 NOP，所以那边侥幸通过），于是 3.9 报
"unsalting does not recover real instruction ids"（5/10 帧）。现在集合 = 编码器键 ∪ 融合键
∪ `NOP`，另外加一条更强的断言：撤销加盐后的 id 必须落在**整个 id 空间**内。两个解释器
7/7 与 10/10 帧全过。

### 12.3 强度继续扩容（对应目标项 (1)）

| 扩容项 | 之前 | 现在 | 证据 |
|---|---|---|---|
| 句柄克隆拼写 | 4 种（原样 / `+=` / `extend` / 临时变量） | **8 种**（再加 `extend((X,))`、切片赋值、绑定方法、临时变量+切片） | `test_clone_evidence.py`：8 种拼写全部可达且文本互异；6 个种子产出 6 份不同分派源码，且每种拼写都在实际产物里出现 |
| 超算子分组长度 | 2–3 | **2–4**（新增四连：循环累加体 `LOAD_FAST;LOAD_FAST;BINARY_OP;STORE_FAST` 一次分派完成） | `test_superop_evidence.py`：`group lengths used: [2, 3, 4]` |
| 超算子词表 | 32 组 | **48 组** | 同上 + 构建期上限断言 |
| 载荷分段乱序 | 随机洗牌（1/24 概率洗成原序，那一份产物就是**连续顺序**存放） | 洗成原序则重抽（上限后改为轮转） | 400 个种子里 identity 顺序 0 次；`test_hardening_evidence.py` 的"parts stored out of order"恢复稳定 |

### 12.4 差分模糊测试逼出的第 12 个缺陷：`except*` 里的**普通异常**

`vm_fuzz.py 400 77` 一次跑出 **25 个不一致**，全部来自同一个模板 `body_exception_groups`：
`try: raise ValueError('single') except* ValueError as group:` ——原生把普通异常**包成
单成员组**交给子句（`group.exceptions == [ValueError('single')]`，message 为空串），VM 却让
异常直接逃出去（子句根本没进）。修复前后实测三条语义：

| 形态 | 原生 | 修复前 VM |
|---|---|---|
| 普通异常 + 类型匹配的子句 | 子句拿到 `ExceptionGroup('', [exc])`，正常结束后不重抛 | 异常逃逸 ✗ |
| 普通异常 + 类型不匹配的子句 | 原异常**原样**逃逸（不包装） | 同 ✓（本来就对） |
| 组异常 + 匹配子句 | 子句拿到拆分出的部分，剩余部分继续逃逸 | 同 ✓ |

修法在 `_vm_check_eg_match`：非组异常且类型匹配时，match 槽是 `ExceptionGroup('', [exc])`
（非 `Exception` 的用 `BaseExceptionGroup`），rest 为 `None`；不匹配时两个槽都是原异常。
修完 `probe_star.py` 从 13 条扩到 **16 条**（新增三条普通异常形态）全绿，`vm_fuzz.py 400 77`
变成 **400/400**。

### 12.5 语料 harness：把"环境性一致失败"和真实验证分开

这一轮顺手量清了一件一直含糊的事：旧的语料数字（27/32）里，**大部分并不是 VM 的验证**。
`vm_corpus.py` 把"两边都失败且输出相同"也算通过，而仓库自带的 `test/test_*.py`（需要原生
工具链、临时资源）在两侧都是同样的失败，于是它们贡献了 26 个"通过"却什么都没验证。

现在 harness：

* 扫描 `examples`/`test`/`tools` 三个目录；
* **先把所有输入快照下来**（`build_pure_vm_demo.py` 会写另一个用例的输入
  `examples/pure_vm_demo_obf.py`，边跑边读等于换靶子）；
* 参考运行与 VM 运行都放在**文件自己的目录**里（有些用例按 `__file__` 找同级文件/模块，
  放进 WORK 会失败——这正是之前 4 个"失败"的真正原因，与 VM 无关）；
* 分类报告：`verified`（两边都成功且逐字节相同）/ `failed`（不一致）/ `agreed-failures`
  （两边同样失败，**不算验证**）。

实测：**5 个真实验证**（`build_pure_vm_demo.py`、`pure_python_maximum_demo.py`、
`pure_vm_demo.py`、`pure_vm_demo_obf.py`（约 500 KB 的产物再走一遍）、
`native_sector_smoke_input.py`）、**0 个不一致**、36 个环境性一致失败。换句话说，"真实文件
不退化"这条以前是用被稀释的数字在撑，现在是 5/5 而且分类诚实。

### 12.6 第 12 轮结束时的门禁

```
3.13: GATE PASS (313)   矩阵 17/17  形态 10/10  操作码族 101/101  async 8/8  钩子 5/5
                        except* 16/16  八套证据全绿  语料 5 真实验证/0 不一致  ABI CONFORMANT
3.9 : GATE PASS (39)    矩阵 17/17  形态 10/10  操作码族 87/87    async 8/8  钩子 5/5
                        七套证据全绿  语料 4 真实验证/0 不一致  ABI CONFORMANT
模糊测试:   vm_fuzz 400 程序（seed 77）= 400/400 一致；600 程序（seed 1234）= 600/600 一致
真机    :   安卓 arm64 / Pydroid CPython 3.13.13，全开强度产物 ARTIFACT-OK，
            stdout 与 PC 原生逐字节相同（0.10s），测后已删除设备文件
```

这是第一次两个解释器同时全绿：3.9 的操作码族从 78/89 一路补到 **87/87**（第十一轮修 6 个，
第十二轮修 2 个），async 从 1/8 到 **8/8**；`except*` 从构建期拒绝到 **16/16**。

## 第 13 轮：载荷元数据去可读化（ABI 9）+ 3.9 的 `__name__` 缺陷

### 13.1 载荷不再"自我介绍"（ABI 9）

在此之前，谁把载荷解出来（掩码 → zlib → JSON），就等于拿到了：**构建用到的全部处理器
名字**（`handler_keys`，等于把指令词表交出去）、融合组的名字对、每一帧的 `name`/`qualname`、
源文件名、以及行号表——也就是"这是一个全量字节码 VM，原文件长这样"。

现在：

* `frames[].name`/`qualname`/`filename` 与顶层 `entry_name` 存成 **按自身长度取流的 XOR 十六进制**
  （`strength.meta_stream` 从已经公开的 `_VM_KEY` 派生，不需要新秘密）；
* 每帧的 `lines` 用载荷级 `meta_mask` 掩码（行号表 + first_line 能还原原文件的行结构）；
* `handler_keys`（全部用到的指令名）**整个删掉**，只留 `handler_count`；`superops` 只留**组长**
  （2/3/4）。运行时不读这两个字段——分派靠数字 id，融合体在 `_VM_SUPEROP_BODIES` 里——
  所以它们此前唯一的读者是人。

装载器在 `_vm_load` 末尾一次性还原（`_vm_decode_metadata`，每帧 ~20 条记录，代价可忽略），
之后所有代码看到的都是明文。实测解出载荷后：`handler_keys` 不存在、`LOAD_CONST` 之类名字
一个不剩、源文件名和函数名都不出现；而产物行为完全不变——`test_metadata_evidence.py` 用
**虚拟化函数的 `__name__`/`__qualname__`** 证明装载期确实解回来了（`('inner',
'outer.<locals>.inner')` 与原生一致）。

ABI 检查器同步更新（`superops` 现在是组长、`handler_count` 取代键表，帧标签用
`strength.decode_meta` 解码），产物 `abi: 9` **CONFORMANT**。

### 13.2 3.9 的函数 `__name__` 拿到了限定名

写元数据证据测试时发现 3.9/3.10 上 `inner.__name__` 等于 `outer.<locals>.inner` ✗：
3.9 的 `MAKE_FUNCTION` 在栈上压的是**限定名**，原实现把它同时赋给了 `__name__` 和
`__qualname__`。CPython 的规则是 `__name__` 取代码对象的 `co_name`、`__qualname__` 取压栈值
（3.9 没有 `co_qualname`，帧记录里也没有更好的来源）。现在按这条规则赋值，
两个解释器上 `('inner', 'outer.<locals>.inner')` 都与原生一致。

### 13.3 顺带量清的两个内省缺口（下一轮）

同一轮里确认了两处**真实差异**，都与调试内省有关，已定位并记录：

1. `sys.exc_info()` 在虚拟化处理器里返回 `(None, None, None)`：VM 用 `_vm_raise` 路由异常，
   解释器自身的"当前异常"从未被设置（原生 `(ValueError, ValueError('x'), tb)`）。
2. `exc.__traceback__` 暴露的是**引擎自己的帧**（实测 16 层，全是产物的行号），而不是用户级
   调用链（原生 2 层）。`traceback.extract_tb`/`print_exc` 因此会打印 VM 内部结构。

两者的修法方向都已明确：在帧记录里给每帧造一个**合成的 frame 对象**（用 `compile` 出来的
函数取其 frame，文件名/函数名/`tb_lineno` 都来自帧记录），异常穿过虚拟化帧时链成
`types.TracebackType`，从而让 `traceback` 模块看到用户级调用链；`sys.exc_info()` 需要让处理器
在"解释器异常状态被设置"的区间里运行，属于引擎结构改动，单独一轮做。

### 13.4 第 13 轮结束时的门禁

```
3.13: GATE PASS (313)   矩阵 17/17  形态 10/10  操作码族 101/101  async 8/8  钩子 5/5
                        except* 16/16  九套证据全绿  语料 5 真实验证/0 不一致  ABI 9 CONFORMANT
3.9 : GATE PASS (39)    矩阵 17/17  形态 10/10  操作码族 87/87    async 8/8  钩子 5/5
                        八套证据全绿  语料 4 真实验证/0 不一致  ABI 9 CONFORMANT
模糊测试:   vm_fuzz 400 程序（seed 4242）= 400/400 一致
真机    :   安卓 arm64 / Pydroid CPython 3.13.13，ABI 9 全开强度产物 ARTIFACT-OK，
            stdout 与 PC 原生逐字节相同（0.09s），测后已删除设备文件
```

**真机操作的一个坑**（记下来省下一轮的时间）：必须用**刚启动的 Pydroid** 侧边栏 Terminal，
那条 shell 才带 Pydroid 的环境（`PATH` 里有 `python`）；从 adb 直接起 `bin/python` 会
①找不到 `libpython3.13.so`（要自己设 `LD_LIBRARY_PATH`）②即使设了也会被 Pydroid 的防篡改检查
拒绝（"This copy of software is corrupted"）——那是应用自己的保护，不是我们的问题。

（"九套证据"= 强度/强度证据/克隆/超算子/加固/反分析/去名化/元数据/分派形态。）

## 第 14 轮：用户级 traceback（+ 行号表一直就是错的）

### 14.1 两个内省缺口里的第一个：`exc.__traceback__`

第 13 轮量出来的缺口（虚拟化异常的回溯是**引擎自己的 16 层帧**、行号全错）这一轮补掉了。
现在的做法：

* 每个虚拟化帧按需产出**替身 frame 对象**（`compile` 出来的生成器取其 frame，文件名/函数名/
  globals 都取自帧记录），缓存到帧上，生成器保活（回溯通常比帧活得久）；
* 异常穿过一帧时在链首插入这一帧的条目，**引擎自己的帧不进入链**——它们在传播途中会被
  解释器插进来，所以每次重建时把「用户级条目」收集起来重新串好（外层在前，与 CPython 一致）；
* 同一帧只记一次（handler 里再 raise 不会重复）。

**修的过程中发现行号表从头到尾就是错的**：3.13 把 `dis.Instruction.starts_line` 变成了
**布尔值**并把行号移到 `line_number`，编码器还在把它当数字读，于是整张行号表只有 1 和 0。
（此前没人发现，因为除了 traceback 没有任何东西读这张表。）现在按版本取行号
（`line_number` → `positions.lineno` → `starts_line`）。

**3.11+ 的 `traceback` 不读条目里的行号**：它用 `tb_frame.f_code` + `tb_lasti` 去查位置表
（`_get_code_position`），所以替身代码必须自带**真实行号表**：替身按帧用到的每个源码行编译一条
语句，条目则拿到「该行对应的字索引 × 2」当 `tb_lasti`。3.9/3.10 直接读 `tb_lineno`（同一条目
也带着），所以两代解释器都精确。

**融合必须落在同一源码行**：融合组整组在首槽执行，异常由后面的部分抛出时会被报成首槽的行
——函数序言被融进第一条语句时，回溯就会指到 `def` 那一行（差一行）。现在融合多加一条前提
「整组同一行」，`_fusion_candidates` 收了行号表来判。

实测（`test_traceback_evidence.py`，两个解释器都跑）：

```
OUT [('<module>', 30, 'tb-evidence.py'), ('outer', 14, ...), ('middle', 10, ...), ('inner', 6, ...)]
```

与原生逐帧一致（名字/行号/文件名），链中没有任何 `_vm*` 引擎帧；re-raise 每帧只记一次；
同帧捕获的异常仍指向自己那一帧。

### 14.2 还没补的第二个缺口：`sys.exc_info()`

处理器里 `sys.exc_info()` 仍是 `(None, None, None)`：它读的是**解释器自己的**异常状态，而 VM
用 `_vm_raise` 路由异常，处理器是在 try/except 块之外运行的。修法（下一轮）是给运行时装一个
**会委派的 shim**（VM 有活跃异常时返回它，否则调用原函数），这样 `traceback.print_exc()` 这类
依赖 `exc_info` 的代码也能工作；需要先做「活跃异常」的进出配对，避免误报。

### 14.3 第 14 轮结束时的门禁

```
3.13: GATE PASS (313)   矩阵 17/17  形态 10/10  操作码族 101/101  async 8/8  钩子 5/5
                        except* 16/16  十套证据全绿  语料 5 真实验证/0 不一致  ABI 9 CONFORMANT
3.9 : GATE PASS (39)    矩阵 17/17  形态 10/10  操作码族 87/87    async 8/8  钩子 5/5
                        九套证据全绿  语料 4 真实验证/0 不一致  ABI 9 CONFORMANT
```

（"十套证据"= 强度/强度证据/克隆/超算子/加固/反分析/去名化/元数据/回溯/分派形态。）

模糊测试 400 程序（seed 5150）= 400/400 一致；真机 aarch64 / Pydroid CPython 3.13.13 上
本轮产物 **ARTIFACT-OK**（0.09s，stdout 与原生逐字节相同），测后已删除设备文件。

## 第 15 轮：类创建不再"先建类、后装成员"

### 15.1 缺陷与重写

类语句此前是交给原生 `__build_class__` 执行的，而它直接用**自己那一帧的 locals** 建类——我们的类体是重映射过的，成员落在一个运行时自己持有的命名空间里，于是建出来的类**一个成员都没有**，只能在事后 `setattr` 装上去。

事后安装的代价是：`type.__new__` 从未见过这份命名空间，于是它做的三件事都要手工模仿（`__init_subclass__`/`__class_getitem__` 隐式 classmethod、`__set_name__`、延迟的父类钩子，甚至要把基类的钩子临时打桩），而且**任何在创建类时读取命名空间的元类都会失效**：`enum.EnumMeta` 看不到成员，`Colour.RED` 就是普通字符串。

现在 `_vm_build_class` 自己做 `__build_class__` 的三步，脚手架全部删掉：

1. `types.resolve_bases` 解析下标基类（`typing.Generic[T]` 靠 `__mro_entries__`），原始元组记进 `__orig_bases__`；
2. `types.prepare_class` 解析元类（语句写的，或基类里最派生的那个）并调用 **`__prepare__`** 拿命名空间——这一步是必需的，enum 的命名空间是 `EnumDict`，成员就是在它的 `__setitem__` 里登记的；
3. 运行类体（把状态指向准备好的命名空间），然后**一次性**调用元类：`metaclass(name, resolved, prepared, **keywords)`。

实测（`test_class_evidence.py`，与原生逐字节对比）：`enum.Enum`/`IntEnum`/`Flag`、`abc.ABC`（含抽象方法拒绝实例化）、自定义元类改写命名空间、元类继承、`__set_name__` 描述符、`super().__class_getitem__`、`typing.Generic[T]` 下标基类、dataclass+enum 组合 —— 全部一致；类关键字只到元类和 `__init_subclass__`、不进命名空间，`metaclass` 被消费而不转发（都与原生实测一致）。

### 15.2 还剩两个类相关缺陷（已定性、有最小复现）

1. **`'str' + super()`**：只有"二元运算左侧是常量、右侧是零参 `super()`"这一种形状编错（`super_alone`、`super_then_concat`、`super_attr_chain`、`'w+' + base()` 都正常）→ 调用几何判定把左侧字符串当成了被调用者。复现：`probe_super_cases.py`。
2. **映射模式的 `**rest`**：`case {'kind': kind, **extra}` 报 `'NoneType' object is not iterable`；`case {'kind': kind}`、序列 `*rest`、`or`+守卫、类模式都正常 → `MATCH_KEYS`/`DICT_UPDATE` 这条 `SWAP` 密集序列的栈形状与 CPython 不一致。复现：`probe_match_cases.py`。

两个都不影响已通过的 17 项门禁，但会让 `examples/stress_client_demo.py` 这个真实文件语料不一致——所以语料门禁现在是**红的**（这正是第 13 轮那次"诚实化"改动的效果：不一致必须让门禁失败，而不是被算成通过）。

## 第 16 轮：类家族最后两个缺陷（映射模式 `**rest` 与 `super()` 属性）

第 15 轮记录了三条类相关红灯里的两条，这一轮把它们全部关掉：`test_class_evidence.py`
十个用例现在与原生逐字节一致，并已挂进门禁（"class creation evidence"）。

### 16.1 映射模式的 `**rest`：`MATCH_KEYS` 的那一格是**键元组**，不是占位 `None`

`case {'kind': kind, **extra}` 报 `'NoneType' object is not iterable`，而 `case {'kind': kind}`、
序列 `*rest`、`or`+守卫、类模式都正常。根因在 `_vm_match_keys`：CPython 的栈效应是

```
inst(MATCH_KEYS, (subject, keys -- subject, keys, values_or_none))
```

——**两个输入都留在栈上**，值压在最上面，中间那一格是**键元组**。我们原来在那里压了个
`None` 当占位符：深度一样，所以只取值不取余项的模式照常工作，只有 `**rest` 会炸——它要用键
元组去删掉余项副本里已匹配的键。改成保留键元组后五个模式用例全部与原生一致。

### 16.2 `'str' + super()`：`LOAD_SUPER_ATTR` 的标志位被算错了位置

只有"二元运算左侧是常量、右侧是零参 `super()`"这一种形状错，其它排列都正常。3.12+ 把
`super().attr` 编译成专用指令 `LOAD_SUPER_ATTR`（oparg 同时带 NULL 与 self 两个标志），
而 `_split_attr_argument` 取标志位写的是 `(argument >> (shift - 1)) & 1`：名字索引在 shift=1
时正确，但 `LOAD_SUPER_ATTR` 的标志占低两位、名字索引在 shift=2，于是取到了 bit 1 而不是
bit 0——**NULL 标志被丢掉**，后面那条 `CALL 0` 就从错误的槽位取被调用者，去调左侧的字符串
（`'str' object is not callable`）。改成 `argument & 1`（CPython 定义里 NULL 恒为 bit 0）。

### 16.3 更深一层：`LOAD_SUPER_ATTR` 的**栈来源**也要标成 NULL

修完标志位后两级继承仍报 `'super' object has no attribute 'greet'`。插桩显示：

```
UNWRAP func='greet' self='GrandChild' args=['NoneType']
SUPERATTR name='greet' flagged=True owner='Child' receiver='NoneType'
```

即第二级的 `super()` 收到了 `self=None`。原因是**编码器的栈来源模拟**：`LOAD_SUPER_ATTR`
被记成"压两个普通值"，而实际第二个是 NULL 标记——于是紧随的 `CALL` 把标记当成了一个参数，
`MethodType` 解包后变成 `self=None`。现在与 `LOAD_ATTR` 用同一条规则：置位时记
`(_TAG_VALUE, ...), (_TAG_NULL, ...)`。

三个缺陷都不在"类创建"本身，而是被类创建修好后才暴露出来的相邻语义面——这也是为什么每修
一条都要跑类证据：它会立刻指出下一条。

### 16.4 处理器体内的生成器表达式（已修）

修完 16.1–16.3 后，两个解释器的门禁都是 19 项绿、只剩语料一个不一致文件
（`examples/stress_client_demo.py`），而且两边都跑完、只差一行：

```
ref: errors: {"ok":[],"type":[],"value":["v"]}
vm : errors: {"ok":[],"type":[],"escaped":["TypeError"],"ok":[],"type":[],"value":[]}
```

最小复现与定量证据（`probe_genexpr_compare.py`）显示，**生成器表达式作为调用实参、且这个调用
发生在 `except`/`except*` 处理器体内**时，编码器给这条 `CALL` 记的几何形状是错的：

```
module_level (正确)   SLOT count=0 kind=0 slot=0 marker=0 extra=1   ← 提升实参形态
in_handler   (错误)   SLOT count=0 kind=3 slot=1 marker=1 extra=0   ← 被记成"方法调用带标记"
```

同一个表达式在模块层是 `slot=0/extra=1`（CPython 的"把非 NULL 槽提升为第一个实参"形态），在
处理器体里却被标成 `kind=3/slot=1`，于是 `.0` 那个隐式实参没被绑上 → 绑定器报
`takes an incompatible argument set: missing a required argument`。注意 `except*` 16/16、
async 8/8、钩子 5/5 当时都是绿的——这条只在"处理器体内 + 调用实参是生成器表达式"这个交叉点上
出现。

```
module_level (正确)   SLOT count=0 kind=0 slot=0 marker=0 extra=1   ← 提升实参形态
in_handler   (错误)   SLOT count=0 kind=3 slot=1 marker=1 extra=0   ← 被记成"方法调用带标记"
```

根因在编码器的**前向栈来源模拟**（`_stack_provenance`）：它原本明确跳过处理器入口——"处理器
只能经由 unwinder 到达，无法描述"——于是 `except` 体内的每个点都退回**字节码反向扫描**，而
反向扫描在这条调用上读错了槽位，把 `slot=0/extra=1`（CPython 的"把非 NULL 槽提升为第一个
实参"形态）读成了"带标记的方法调用"，生成器表达式于是被当成零参调用，绑定器报
`takes an incompatible argument set: missing a required argument`。

修法：**给处理器入口播种**而不是跳过。unwinder 的栈效应是确定的（保留 `depth` 个槽，条目要求
时再压 `lasti`，最后压异常），所以每个处理器以"`depth + lasti + 1` 个未知标签"进入工作队列；
真正重要的是处理器**内部**新压入的槽仍带自己的标签。修完两种上下文记录的几何完全一致，语料
转绿。

配套：`probe_star.py` 从 16 条扩到 **19 条**（新增三个"处理器体内的生成器表达式"用例：`except*`
体内、普通 `except` 体内、循环后进入处理器），并把语料 harness 补上一条**语法跳过**——3.9 上
`except*` 文件根本不能解析，那不算 VM 的不一致（现在计为 `SKIP-SYNTAX` 而不是 failed）。

### 16.5 harness 卫生：语料不会再把临时文件当成目标

语料为了"让被测文件看到自己该看到的目录布局"，会在被测文件旁边写 `_ref_x.py`/`_vm_x.py` 两份
副本再删掉。某次崩溃跳过了清理，于是一次扫描把上一次的副本当成了**新目标**，再写副本的副本
——递归下去，每轮生成一代 VM 构建，单文件耗时数分钟，而且"通过"毫无意义。这一轮把 14 个残留
文件清掉了，并让扫描**按前缀跳过并顺手删除**这些文件（`sweep_targets`）。

## 第 17 轮：载荷词表也去可读化（ABI 10）

### 17.1 还剩下什么可读的

第 13 轮的 ABI 9 把载荷的**标签**（`name`/`qualname`/`filename`/`entry_name`、行号表、指令词表）
去掉了，但解出载荷仍能直接读到**程序自己的词表**：`names`（整个名字池）、`varnames`/`freevars`/
`cellvars`（标识符池）、以及 `consts` 里的字符串常量。也就是说"谁把掩码解开，谁就拿到程序的
名字与字面量"——这正是源码侧去名化（`mangle.py`）要防的事，却在数据侧漏了一路。

ABI 10 把这一路补齐：四个字符串池逐项编码，常量按 `_encode_const` 的形式递归编码其中的程序
字符串；带"自编码"性质的键（`__const__` 标签、float 的 `text`、complex 的 `real`/`imag`、
bytes 的 `hex`）两侧用同一条规则跳过——把标签本身也编码掉，装载器就读不懂自己的格式了。
装载期一次性还原（`_vm_decode_metadata`），所以引擎的热路径仍然读普通 list，代价为零。

### 17.2 证据（`test_vocabulary_evidence.py`，已进门禁）

用一个刻意"满是可识别符号"的样例（类名 `Widget`、方法 `describe`、函数 `combine`、嵌套
`inner`、类属性字符串 `alpha`、全局 `SECRET_LABEL`、字面量 `unmistakable-literal-7f3a`）：

```
abi          : 10
leaked       : none          ← 上面每个拼写都不再出现在解出的载荷里
（字符串池与常量的逐项扫描：没有一项不是十六进制编码）
artifact runs: True
output same  : True          ← 与原生逐字节一致
ABI 校验     : CONFORMANT
```

一个诚实的边角：载荷**自身 schema** 的字段名（`salt`/`names`/`skip`/`program`…）仍然明文可见
——第一次跑证据测试时 `salt` 就是这么误报的（帧记录里的 `"salt":50`）。那是格式而不是程序内容，
但它也是下一步可以按构建改名的一层（相当于把 ABI 9/10 的做法用在 schema 上）。

### 17.3 门禁

```
3.13  GATE PASS (313)  20 项：矩阵17/17 形态10/10 操作码族101/101 async8/8 钩子5/5 except*19/19
                       13 套证据全绿（新增 vocabulary evidence）  语料 7/0  ABI 10 CONFORMANT
3.9   GATE PASS (39)   矩阵17/17 形态10/10 操作码族87/87  async8/8 钩子5/5
                       12 套证据全绿  语料 5/0（2 跳过）  ABI 10 CONFORMANT
模糊测试 400/400 一致（seed 10101）
```

## 第 18 轮：载荷格式也去可读化（ABI 11）+ 并行扫描互斥

### 18.1 最后一层明文：schema 字段名

ABI 9 去掉了标签，ABI 10 去掉了词表，但**载荷自身的格式**仍然明文可读：`"frames"`、`"program"`、
`"salt"`、`"opmask"`、`"consts"`、`"names"`、`"exctable"`…… 谁把掩码解开，谁就拿到"这是一个
全量字节码 VM、帧记录长这样"的说明书。

ABI 11 用同一个流（`strength.encode_keys`）把**每一个映射键**改写：装载器先把键解回来（ABI 检查
本来就要读 `abi`），再做值解码（值解码要靠键名决定编什么，所以顺序不能反）。改键与值编码同源，
但实现上是个纯结构遍历，装完载引擎读到的仍是原来那些字面名，热路径零代价。

顺序在两侧都很关键：**编码时键最后做**（前面的步骤都靠键名判断），**解码时键最先做**。

### 18.2 证据

`test_vocabulary_evidence.py`（已进门禁）现在查两件事：

```
leaked       : none        ← 源码级拼写（类名/函数名/参数名/字面量/全局）一个都不出现
schema leaked: none        ← 载荷字段名（frames/program/salt/opmask/consts/… 22 个）一个都不出现
artifact runs: True
output same  : True        ← 与原生逐字节一致
ABI 校验     : CONFORMANT
```

配套：`payload_tools.py` —— 一个**独立解码器**（掩码 → zlib → 键解码 → 值解码），门的四个证据
套件（metadata/vocabulary/hardening/superop）都改用它，避免每个测试各写一份解码逻辑；ABI 检查器
同样先做键解码。

### 18.3 顺带修掉的并行扫描竞态

跑两个解释器的门禁是**两个语料扫描同时在跑**，而扫描会把 `_ref_x.py`/`_vm_x.py` 两份临时副本写在
被测文件**旁边**——于是两边互相删对方的副本，受害者表现为"某个文件不一致"。这一轮给扫描加了
互斥锁（`corpus.lock`）：一次只允许一个扫描，第二个等待。修之前 3.9 门禁报 corpus FAIL 而单独跑
同一条语料是 5/0——现在两个门禁并跑也稳定。

### 18.4 门禁

```
3.13  GATE PASS (313)  20 项全绿：矩阵17/17 形态10/10 操作码族101/101 async8/8 钩子5/5
                       except*19/19  13 套证据全绿  语料 7/0  ABI 11 CONFORMANT
3.9   GATE PASS (39)   19 项全绿：矩阵17/17 形态10/10 操作码族87/87 async8/8 钩子5/5
                       12 套证据全绿  语料 5/0（2 跳过）  ABI 11 CONFORMANT
模糊测试 400/400 一致（seed 11111）
```

## 第 19 轮：操作数掩码改成按位次（ABI 12）

### 19.1 一帧一个掩码的问题

操作数原来是"每个整数 XOR 该帧的 `opmask`"：一个常量槽、一个名字索引、一个跳转目标、一个调用
几何，全都用同一个 32 位常数。**只要有一对已知的明文/密文，整帧的操作数就全露了**——攻击者甚至不
需要跑装载器。

ABI 12 把掩码改成**位置的函数**（`strength.operand_word(opmask, index)`，splitmix 风格的一步
混合）：同一个数字在帧里出现两次，存下来的字节一定不同；恢复出一个操作数，对下一个没有任何帮助。
位置在**整个帧内按前序连续计数**（不是每条指令重置），两侧走的是同一个顺序：构建侧封印时，
装载侧把整帧程序解码一次并缓存（`_vm_program` 本来就只在首次访问时解码一次，所以热路径仍是读
普通 list）。

ABI 检查器的独立解码器、以及硬化证据测试里的解码器都跟着改成"整帧一次走"——它们若按指令重置
计数，第一个操作数之后全部解错，然后会把跳转目标报成越界。

### 19.2 证据（`test_hardening_evidence.py`，新增 4a 小节）

```
distinct operand masks       : 7/7          ← 每帧掩码互不相同（原有检查）
repeated operands            : 158 (158 stored differently)   ← 新增：重复的操作数没有一个存成同样的字节
instructions with masked ops : 235/235
FAILURES: none
```

最后一条正是这一层存在的理由：旧的"一帧一常数"下，这 158 个重复操作数会全部存成相同字节。

### 19.3 门禁

```
3.13  GATE PASS (313)  20 项全绿（矩阵17/17 操作码族101/101 except*19/19 …）语料 7/0  ABI 12 CONFORMANT
3.9   GATE PASS (39)   19 项全绿（矩阵17/17 操作码族87/87 …）语料 5/0（2 跳过）  ABI 12 CONFORMANT
模糊测试 400/400 一致（seed 12121）
```

## 第 20 轮：帧内指令编号改成**按构建的置换**（ABI 13）

### 20.1 循环平移的问题

原来每帧的指令编号是 `(id + salt) % n` —— 一个**循环平移**。它有两个说不出口的弱点：

* **平移保持差值**：在原始 id 空间里相邻的两条指令，在任何帧里都还是相邻的，结构规律照旧泄漏；
* 一对已知明文/密文就能解出 `salt`，然后**整帧**的编号全部还原。

ABI 13 改成**按构建抽出的置换** `perm`（`stored = perm[plain]`）：

* 两个编号之间的关系不再说明两条指令之间的关系；
* 解出一对只命名一个条目；
* 仍然保证**每帧互不相同**（抽到与任何前帧相同、或与恒等映射相同的就重抽；小空间兜底用轮换，
  而不是死循环）。

代价仍然是零：帧的分派表按 `table[perm[plain]] = selector[plain]` 构建一次（每帧一次、缓存在帧
记录上），所以**存储编号本身就是表的下标**，分派循环里还是一次普通 list 索引，没有任何模运算。
selector 仍是封印在产物里的（`_VM_SEAL`）——所以拿到置换但拿不到 selector，一样读不出指令。

### 20.2 证据（`test_hardening_evidence.py`）

```
distinct id permutations    : 7/7        ← 每帧置换互不相同
frames whose ids invert into the shared space : 7/7
ids recovered by inverting the permutation    : 59
frames whose stored ids differ from plain     : 7/7
FAILURES: none
```

新增两条硬性断言：① 每帧的 `perm` 必须是 id 空间的一个**真置换**（排序后等于 `0..n-1`）；
② **不允许是平移**（`perm[i] - i` 必须不是常数）——旧的实现正是平移，这条断言就是防止它被
无意间改回去。

配套更新：`vm_abi_check.py` 的 `FRAME_FIELDS`（`salt` → `perm`）、独立解码器改为求逆置换，
`test_superop_evidence.py` 的融合计数同样改为求逆。

### 20.3 门禁

```
3.13  GATE PASS (313)  20 项全绿（矩阵17/17 操作码族101/101 except*19/19 …）语料 7/0  ABI 13 CONFORMANT
3.9   GATE PASS (39)   19 项全绿（矩阵17/17 操作码族87/87 …）语料 5/0（2 跳过）  ABI 13 CONFORMANT
模糊测试 400/400 一致（seed 13131）
```

## 第 21 轮：协议压力样本逼出的三个真缺陷（+ 一个已定性的待修）

这一轮不加强度，而是写了一个"协议层"压力样本（`examples/stress_protocol_demo.py`：运算符重载、
描述符、协作继承、元类钩子、生成器 send/throw/close、`yield from`、async 生成器、`async with`、
异常链、异常组、`__slots__`、映射/序列协议、`functools`/`dataclasses`/`enum`/`itertools`……全部本地
确定性）。它在 VM 下第一次跑就暴露出三个**真**缺陷，每个都能定位到具体分支。

### 21.1 生成器体内的调用几何全部退化成"反向扫描"

`yield from (x * 2 for x in range(3))` 报
`TypeError: <genexpr>() takes an incompatible argument set: missing a required argument: '__vm_implicit0'`。

用包装法观测编码器的决定（`probe_genexpr_path.py`）：

```
（修复前）KIND CALL count=1 stack=None -> None      ← 前向模拟没有这一点的来源
          SCAN CALL count=1 -> ('null', 8)          ← 退回反向扫描，把 range() 的 NULL 认作本调用的标记
          SCAN CALL count=0 -> ('null', 8)          ← 于是生成器表达式被当成"带标记的方法调用"，0 实参
（修复后）KIND CALL count=1 stack=['value','value','null','value'] -> [1,1,1,0]
          KIND CALL count=0 stack=['value','value'] -> [0,0,0,1]   ← 正确的"提升实参"形态
```

根因：**生成器帧的第二次进入没有被建模**。`RETURN_GENERATOR` 把生成器交还调用者，真正执行是从
它后面的 `POP_TOP` 开始、并且栈上带着调用者送进来的值（普通 `next` 就是 `None`）。模拟从空栈
走进序言，`POP_TOP` 下溢 → 整帧变成"不可描述" → **生成器体内的每一条调用都由反向扫描决定几何**
（这正是上一个"处理器体内生成器表达式"缺陷的同族问题）。修法：把 `RETURN_GENERATOR` 当作那一趟的
终结符，并以"栈上有一个值"播种它后面的恢复点。

### 21.2 `SEND` 对普通迭代器用了 `send()`

`yield from range(3)` 报 `'range_iterator' object has no attribute 'send'`。3.13 的 `yield from`
走 `GET_YIELD_FROM_ITER`+`SEND`，而 `SEND` **无条件调用 `.send`**；CPython 对"没有 `send` 的普通
迭代器 + 送进来的值是 `None`"走 `tp_iternext`。3.9 那条路径（`_vm_yield_from`）一直是对的，只有
3.11+ 的 `SEND` 漏了这一支。

### 21.3 `CALL_FUNCTION_EX` 只接受 tuple/list 作为位置参数

`asyncio.gather(*(double(i) for i in range(3)))` 报 `'generator' object is not callable`。
`CALL_FUNCTION_EX` 的位置参数是**任意可迭代对象**，而我们的实现写成"仅当它是 tuple/list 时才
弹出"，于是生成器留在了栈上、可调用者从错误的槽位取到**生成器本身**。关键字映射那一支也顺手
收紧：置位时它就是映射（编译器构造的），此前"只有是 dict 才读"会让映射子类或非映射把下面所有
槽位错位。

### 21.4 已定性、下一轮修：`async with` 的清理路径

```
aenter_clean       ok   （正常进入/退出）
aexit_swallows     BAD  RuntimeError: Task got bad yield: True
aexit_propagates   BAD  RuntimeError: Task got bad yield: False
async_for          ok
```

即"`__aexit__` 需要做决定（吞掉或放行）"时，等待结果被当成协程的 yield 交给了事件循环。最小复现
在 `probe_async_with.py`（两个 BAD 用例）。样本文件先放进语料的 `SKIP_TARGETS` 并写明原因——
它留在树里，修好后删掉那一行它就自动变成被测目标。

**第 21 轮追查到的边界（下一轮从这里继续）**：

* **不是融合引起的**：`SUPEROP_COUNT = 0`（完全关闭超算子）下同样失败，逐字节同一条错误。
* 帧里**确实有**这些指令：`main` 的 42 个槽位依次是
  `BEFORE_ASYNC_WITH GET_AWAITABLE LOAD_CONST SEND YIELD_VALUE RESUME JUMP_BACKWARD_NO_INTERRUPT
  END_SEND …`，异常路径上是 `PUSH_EXC_INFO WITH_EXCEPT_START GET_AWAITABLE LOAD_CONST SEND …`。
* 但把 `_vm_send` / `_vm_get_awaitable` / `_vm_with_except_start` 插桩后**一次都没打印**：
  未混淆（`mangle=False`）的产物里这三个定义各只有一份、分派里也确实按名字调用它们，程序里
  也确实有这些槽位——却没有任何一次调用发生。所以下一轮的第一个动作是把插桩下探一层：
  在**分派入口**（shard/superop 那一层）打印被执行的槽位与 opcode 名，看 `main` 帧在异常路径上
  到底执行了哪几个槽位。这一步能把"程序里有、但没执行"与"执行了别的分支"区分开。

### 21.6 修掉了：`SEND` 的第二个操作数不是"跳转标志"（第 16 轮）

按上面的计划把插桩下探到**引擎循环**（每个槽位打印 pc/存储 id/栈深）后，轨迹是决定性的：

```
19 PUSH_EXC_INFO → 20 WITH_EXCEPT_START → 21 GET_AWAITABLE → 22 LOAD_CONST
23 SEND → 24 YIELD_VALUE ✗ → 27 CLEANUP_THROW → 37 COPY → 38 POP_EXCEPT → 39 RERAISE …
```

`SEND` 执行了，却没有跳到 `END_SEND`，直接掉进 `YIELD_VALUE`，于是 `__aexit__` 的返回值被当成了
协程的 yield。对照原生字节码，两条路径的差别一眼可见（`arg` 是**跳转增量**，不是带标志位的位域）：

```
（正常路径）30 SEND arg=3 target=40      ← arg 是奇数
（异常路径）78 SEND arg=4 target=90      ← arg 是偶数
```

而我们的运行时写的是 `if int(flag): frame.pc = int(target)` —— 把增量的**最低位**当成了"要不要跳"的
标志位。于是**跳不跳取决于到 `END_SEND` 的距离是奇是偶**：正常路径 delta=3（奇）能跳，异常路径
delta=4（偶）不跳 → 掉进 `YIELD_VALUE` → `RuntimeError: Task got bad yield: True`。

修法：`SEND` 在 `StopIteration` 分支上**无条件跳转**（`target` 就是编译器解析好的 `END_SEND`，它总在
await 循环之后）。第二个操作数保留在载荷格式里但不再参与决定（ABI 版本不动）。

实测（`probe_async_with.py`）：`aenter_clean` / `aexit_swallows` / `aexit_propagates` / `async_for`
四个用例全部与原生一致；协议压力样本 `examples/stress_protocol_demo.py` 现在**整份通过**（34 行输出
逐字节相同、覆盖率 FULL），于是把它从语料 `SKIP_TARGETS` 里移出——它现在是**被测目标**。常驻回归
用例 `async_with_exit_decides` 也进了 `vm_ops.py`（105/105）。

门禁（两个解释器同时全绿）：

```
3.13  GATE PASS (313)  20 项全绿  操作码族 105/105  语料 8 真实验证/0 不一致  ABI 13 CONFORMANT
3.9   GATE PASS (39)   19 项全绿  操作码族  90/90   语料 5/0（3 跳过）        ABI 13 CONFORMANT
模糊测试 300/300 一致（seed 16161）
```

语料的真实验证数从 7 涨到 **8**（协议压力样本加入），3.9 的跳过数从 2 涨到 3（该样本用了 3.11+
才有的 `except*`，因此 `SKIP-SYNTAX` 而不是算作不一致）。
* 现象本身（`Task got bad yield: True`）说明"`__aexit__` 的返回值被当成协程的 yield 交给了事件
  循环"，即 `SEND` 的 StopIteration 分支**没有跳到 `END_SEND`**、直接落进了 `YIELD_VALUE`；
  可疑点是异常路径上 `SEND` 的 jump flag/目标的处理（正常路径的 await 是好的，`aenter_clean`
  通过）。下一轮先量这一条：在异常路径的 `SEND` 上打印 `flag`/`target`/`frame.pc`，看它是否
  真的跳了。

### 21.5 三个修复都补了常驻回归用例

`vm_ops.py` 新增三条（生成器体内的生成器表达式、`yield from` 普通迭代器、`*` 展开任意可迭代）：

```
3.13  opcode families 104/104 ok      （三条新用例全过）
3.9   opcode families  89/89 ok
模糊测试 400/400 一致（seed 14141）
两个解释器门禁 GATE PASS（20 项 / 19 项），语料 7/0 与 5/0
```

## 第 22 轮：异步协议第二遍（新开一个待修缺陷）

第 16 轮之后没有已知语义缺陷，于是又写了一份"异步协议第二遍"压力样本
`examples/stress_async_demo.py`：手写 `__aiter__`/`__anext__`（不是 async 生成器，走
`GET_AITER`/`GET_ANEXT`）、`async for` 的 `break`/`continue`/推导式（`END_ASYNC_FOR` 与清理）、
`contextlib.asynccontextmanager`、手写 `__await__`、`try`/`with` 里的 `await` 清理顺序、
`athrow`/`aclose`（`CLEANUP_THROW` 路径）、任务取消。

### 22.1 已通过的部分

`consume`（含手写异步迭代、break/continue、异步推导式）、`managers`（含 asynccontextmanager
吞掉/放行）、`awaitables`（手写 `__await__` 与 gather）、`cleanup`（同步/异步 with 与 await 的
清理顺序，逐项一致）、`generator_driving`（`__anext__`/`asend`/`athrow`/`aclose`）、
`throw_into_generator`（投掷进生成器并 finally）——这些在 VM 下与原生逐行一致。

### 22.2 待修：任务取消时的 `CancelledError` 逃出 `except`

```
sample: examples/stress_async_demo.py → cancellation() 处失败：
        asyncio.exceptions.CancelledError 从 long_running 逃到 main
        （finally 里的 cleanup 跑了，但 except asyncio.CancelledError 分支没进）
```

**最小复现与矛盾对**（`probe_cancel_interaction.py`）：

```
probe_cancel.py             cancel_event_wait / cancel_sleep / cancel_with_finally /
                            raise_from_await / two_awaits_in_try / closure_two_awaits
                            6/6 全过（同样的"两次 await + except CancelledError + finally"形状！）
probe_cancel_interaction.py cancel_alone / drive_then_cancel / throw_then_cancel /
                            cancel_then_drive   4/4 全 BAD
```

也就是说：**几乎相同的程序，一份通过、一份失败**——差别只在帧的**排布**（那份失败的在前面多定义了
几个协程，槽位编号和异常表都不同）。这和第 16 轮那个 `SEND` 缺陷同族：**看起来一样的语义，取决于
位置/奇偶**。所以下一轮的第一件事就是把两边的 `long_running` 帧并排 dump（`program` + `exctable`），
找出"同一段源码在两张表里对应到不同分支"的那一处。

引擎循环轨迹（本轮已有的工具）显示失败路径确实进了清理代码：

```
long_running pc=68 RERAISE ← … 之后是 POP_EXCEPT/RERAISE/PUSH_EXC_INFO/LOAD_FAST/LOAD_ATTR/
                             LOAD_CONST/CALL/POP_TOP/RERAISE/COPY/POP_EXCEPT/RERAISE
异常表： [[3,11,41,0,0], [11,12,37,2,0], [12,25,41,0,0], [25,26,39,2,0], [26,30,41,0,0], …]
```

即"投递到 `except` 的入口可能是对的，但清理路径的某一步把异常又抛了出去"。样本先放进
`SKIP_TARGETS` 并写明原因——修好后删掉那一行它就自动成为被测目标。

### 22.3 第 18 轮的追查：机制已经清楚，还差最后一跳

**异常表本身是对的**：把我们的 `exctable` 按"槽位 → 原生偏移"翻译回去，逐帧与 CPython
`dis._parse_exception_table` 对照——两份样本的**每个帧都完全一致**（`probe_exctable_diff.py`）。
所以问题不在表，而在**投递状态**。

**`long_running` 的链其实是对的**（`probe_cancel_raise.py` 打印每次 `_vm_raise` 的 `lasti`）：

```
RAISE long_running lasti=11  CancelledError     ← 挂在 await 循环的清理区间
      37 ← … 52 ← 56 ← 63 ← 68                  ← 依次走 finally 清理与子句里的裸 raise
```

六个入口 = `finally` 清理 + `except asyncio.CancelledError` 子句里那句 `raise` 的重抛，与 CPython
的多趟路由一致。

**真正的异常在"接住它的那一帧"**：`cancel_case` 收到的不是 `CancelledError`（`throw`），而是
**`GeneratorExit`（`close`）**：

```
RAISE cancel_case lasti=34 / 43 / 59 / 62 / 64  type=GeneratorExit
```

于是 `except asyncio.CancelledError` 永远匹配不上，异常一路逃到 `main`——这就是样本失败的原因。
换句话说：**我们交给 asyncio 的是裸生成器**（`_vm_Coroutine.__await__` 直接返回
`self._vm_generator`），所以 asyncio 的 `close()`/`throw()` 落在那条生成器上、绕过包装对象；
再把 `_vm_Coroutine.close` 插桩后一次都没打印，正好印证了这条路径。

**下一轮的最后一跳**：量清"`cancel_case` 里的 `await task` 到底有没有抛"——即在 `cancel_case` 帧
的 `await` 之后、`except` 入口处打印 `frame.lasti` 与栈顶类型；如果它从未抛，问题就在我们驱动
被取消 Task 的那一步（`SEND`/`GET_AWAITABLE` 对 Task/Future 的处理），如果抛了却被转成
`GeneratorExit`，问题就在 `__await__` 暴露裸生成器这一处设计。

### 22.4 第 19 轮：异常被**投进了两个协程包装**

`probe_await_task.py` 把驱动与 `SEND` 一起插桩后，得到（`pending` 是"被 throw 进这一帧的异常"）：

```
DRIVE long_running pending='CancelledError'    ← 内层任务：正确
DRIVE main         pending='CancelledError'    ← ✗ main 也被 throw 了
DRIVE cancel_case  pending='GeneratorExit'     ← 而被 close 的却是 cancel_case
```

再给 `_vm_Coroutine` 的 `send`/`throw`/`close` 插桩（`probe_wrapper_identity.py`），看到
**两次 throw 落在两个不同的包装生成器上**：

```
WRAP throw gen=…298576 exc=CancelledError()    ← 先
WRAP throw gen=…297856 exc=CancelledError()    ← 后
```

按创建/首次 send 的顺序，297856 是先建的那个（`main`）、298576 是后建的（`cancel_case`）——
也就是说**取消被投递给了两个协程**，而 natively 只应有一个（内层 task 的协程）。多出来的那一次
落在 `main` 上，于是异常从 `main` 逃出，`cancel_case` 反而只收到 close。

**下一轮的第一步（只需一次运行）**：把"生成器 id ↔ 帧名"的对应打出来——在运行时的协程包装
构造处（`grep -n "_vm_Coroutine(" builder.py`）插一行
`print(id(generator), frame.code.get('name'))`，就能把上面两个 id 归属到具体帧，从而判定多出来的
那次 throw 是谁发的（`asyncio` 的主任务被取消，还是我们把主任务的取消请求转发错了）。

### 22.5 归属完成：取消在"await 被取消的 Task"那一步被丢掉了

`probe_wrapper_identity.py` 在包装构造处打上"生成器 id ↔ 帧名"之后：

```
MAKE gen=…88320 name='main'
MAKE gen=…88800 name='cancel_case'
MAKE gen=…89040 name='long_running'
WRAP throw gen=…89040 exc=CancelledError()    ← long_running：正确（内层任务被取消）
WRAP throw gen=…88320 exc=CancelledError()    ← main：多出来的那一次
（cancel_case 的包装 gen=…88800 从未收到 throw，只被 close）
```

再把每个 `SEND` 连"接收者类型"一起打（`probe_send_chain.py`）：

```
SEND main         recv=generator
SEND cancel_case  recv=coroutine_wrapper
SEND long_running recv=coroutine_wrapper
SEND main         recv=generator
SEND cancel_case  recv=coroutine_wrapper
SEND cancel_case  recv=FutureIter        ← await task，最后一条
（此后 cancel_case 再没有任何异常被抛入，也没有走 except 分支）
```

结论：**`cancel_case` 里那句 `await task` 根本没有抛**——`SEND` 的接收者是 `Task` 的
`FutureIter`，它既没有抛出 `CancelledError`、也没有让帧进入 `except` 分支，于是取消在这一步被
丢掉，`cancel_case` 一直挂在 await 上，直到收尾时被 close（`GeneratorExit`）。

**下一轮的起点（最小、可判定）**：单独验证这个原语——在 VM 里与原生各跑一次
"对一个已取消的 Task 手动迭代 `task.__await__()`"，看 `next()`/`send(None)` 分别抛什么；
原生抛 `CancelledError`，如果我们的 `SEND` 把它读成了 `StopIteration`（或什么都没读到），
那修法就在 `_vm_send`/`_vm_get_awaitable` 对 `FutureIter` 这一类的处理上。

### 22.6 第 20 轮：触发条件缩到 5 行，且**与 await 原语无关**

先把原语单独测了（`probe_cancelled_await.py`）——原语**全对**：

```
manual_iter_send        ok   （await 一个已取消 Task 的 __await__()，send/next 都抛 CancelledError）
manual_iter_next        ok
await_task              ok   （直接在 main 里 await 被取消的 Task → except 命中）
await_future_cancelled  ok   （await 一个已取消的 Future → except 命中）
```

再把同一个 `await task` 放进**被别的协程 await 的函数**里，就坏了：

```python
async def inner():
    task = asyncio.ensure_future(body())
    await asyncio.sleep(0)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        return 'inner-caught'      # ← 原生到这里；VM 里根本进不来
    return 'inner-missed'

async def main():
    return await inner()           # ← 只差这一层嵌套
```

触发条件因此是：**"await 被取消的 Task"发生在一个自身被 await 的虚拟化协程里**（一层就够，
两层同样坏）。扁平/嵌套两份 trace（`probe_flat_vs_nested.py`）：

```
flat  : … SEND main recv=FutureIter → returned NoneType → stdout 'OUT caught'
nested: … SEND inner recv=FutureIter → returned NoneType → SEND main returned NoneType
         → error: asyncio.exceptions.CancelledError（inner 的 except 从未执行）
```

两份 trace 的 `SEND` 都是"yield 出去、稍后被恢复"，区别只在**取消最终被 throw 进哪一帧**：
嵌套时它落在 `main` 上（`WRAP throw gen=…main`），而 `inner` 的包装从未收到 throw，只被 close。

**修法方向**（下一轮，风险受控、可验证）：帧上记录"当前 `SEND` 正在等待的接收者"，当异常被
throw 进一个正挂在该 `SEND` 上的帧时，先把异常**转发给那个接收者**（原生 `throw`），只有当它
自己也把它抛出来时，才按帧内异常路由——这正是原生"内层协程的 `except` 先命中"的行为。

## 第 23 轮：异步取消缺陷已修（throw 要转发给"正在 await 的对象"）

22.6 给出的方向是对的，但"转发"这一步的**投递点**必须和 CPython 一样，否则修不好。

### 23.1 根因：CPython 把这种异常投给 `CLEANUP_THROW`，不是投给帧自己的处理器

3.13 下 `await inner()` 的原始反汇编（含异常表）：

```
  8 LOAD_GLOBAL inner          异常表 [8,34) → 帧自己的 except（depth 0）
 18 CALL
 26 GET_AWAITABLE
 28 LOAD_CONST None
 30 SEND 3 (to 40)
 34 YIELD_VALUE                异常表 [34,36) → CLEANUP_THROW（depth 2）
 36 RESUME                     异常表 [36,42) → 帧自己的 except（depth 0）
 38 JUMP_BACKWARD_NO_INTERRUPT (to 30)
 40 END_SEND
 44 CLEANUP_THROW              异常表 [44,46) → 帧自己的 except
```

所以：帧停在 `YIELD_VALUE` 上时被 throw，异常先落到 `CLEANUP_THROW`——它是 `yield from` 的
throw 规则：**异常先交给被 await 的对象**，对方不处理才（重抛后再查一次表）回到本帧。
原生实测印证（`main` 里用 `try/except BaseException` 包住 `await inner()`）：

```
main before
inner caught          ← inner 的 except 命中
main got inner-caught ← main 的 except 从未执行
```

我们原来的驱动按 `frame.lasti`（停在的 `YIELD_VALUE`）查表 → 正好命中 CLEANUP_THROW 那格
（depth 2、接收者还在栈上），于是异常既没进内层协程、也没进本帧的 `except`，直接逃出——
这就是 22.5 看到的"取消在 `await task` 这一步被丢掉"。

### 23.2 修法：帧上记住"在等谁、从哪条 SEND、完成时跳哪"

* `_Frame.awaited`：当前 `SEND` 正在等待的接收者；`_Frame.await_pc`：这条 `SEND` 自己的槽位；
  `_Frame.await_target`：它的跳转目标（即 `END_SEND`）。`_vm_send` 在"接收者挂起"分支记录三者，
  正常完成时清空 `awaited`。
* `_vm_exec_gen` 的 pending 分支（异常被 throw 进帧）现在三条路：

  1. `receiver.throw(error)` 抛 `StopIteration`（对方处理完并返回）→ 把返回值压在接收者之上、
     `pc = await_target`——与 `_vm_send` 正常完成时留下的栈形状**完全一致**；
  2. 抛别的异常（对方也放行）→ `lasti = await_pc` 再走本帧异常路由（对应 CPython 从
     `CLEANUP_THROW` 重抛后重新查表、落在本帧 `try` 上）；
  3. 对方**又挂起**（yield 出新值）→ 把新值交给外层、继续挂在它上面（正常 await 循环）。

两个中途失败的版本也记在这里，避免重犯：把 `frame.resume` 设成返回值再继续（停在的
`YIELD_VALUE` 之后本来就没有值可压，await 循环里的 `SEND` 在空栈上取接收者 →
`IndexError: list index out of range`）；以及直接按本帧 `lasti` 路由（就是 22.5 的丢取消）。

### 23.3 证据

```
probe_cancelled_await.py      7/7   （修前 4/7；nested_one_level / nested_two_levels /
                                     nested_with_event_wait 由"异常逃逸"变成 inner-caught）
probe_cancel.py               6/6
probe_cancel_interaction.py   4/4   （22.2 里"几乎相同的程序一份过一份挂"的那对，现在都过）
probe_async.py               12/12  （新增 4 例永久回归：cancel_awaited_task /
                                     cancel_nested_await / cancel_deep_chain /
                                     cancel_then_await_again——最后一条走的是上面的第 3 条路）
examples/stress_async_demo.py 从 SKIP_TARGETS 移出 → 3.13 上 27/27 代码对象、全量覆盖、逐行一致
                             （3.9 上另有既有的 async for 缺陷，见 23.5 与开放项）
```

四个探针与 `probe_async.py` 都在**两个解释器**上跑过（3.13 与 3.9 都是上面这些数字）。

### 23.4b 语料门禁在一小时内两次"假死"的真因（harness 修复）

两次门禁都停在 `vm_corpus.py` 上一小时、CPU 为 0。原因不是被测目标，而是**互斥锁文件**：
上一次被中止的扫描留下了 `<PROJECT_ROOT>\corpus\corpus.lock`，后续每次扫描都在等它，直到
一小时期限后 `SystemExit`——而锁文件里写的 PID 早已不存在。修法：锁文件写入持有者 PID，
等待方发现持有者已死就删除并接管；期限缩到 900 秒。另外给每次运行加了 600 秒超时（超时按
`TIMEOUT` 计入失败并打印目标名）、每个目标开始前打印一行（下次再有卡死，日志直接点名）。
语料现在是 3.13 9 通过 / 0 不一致、3.9 5 通过 / 0 不一致。

本轮门禁见文末"验证方法"。

### 23.4 3.9/3.10 是另一条委托协议，也要同样处理

3.9/3.10 没有 `SEND`：`await`/`yield from` 走 `YIELD_FROM`，帧被挂起时记的是**这条指令自己的
槽位**（它会再跑一次），完成后是"把子迭代器的返回值原地替换掉它、继续下一条"。所以转发逻辑
按异常表模式分两种收尾：

* `SEND`（3.11+）：接收者仍在栈上，结果压在它上面，`pc` = 这条 `SEND` 的目标（`END_SEND`）；
* `YIELD_FROM`（3.9/3.10）：`stack[-1] = 返回值`，`pc` = 下一条指令；并且转发后"对方又挂起"的
  那条路要顺手置 `delegating = True`——3.9/3.10 靠它区分"真 yield"和"委托中的挂起"。

两处都记了 `_Frame.await_pc`/`await_target`，3.9 这边的槽位是**递减之前**的指针减一（引擎在
派发前已经把指针推进过），第一次写反了，症状是 `IndexError: list index out of range`。

证据（两个解释器都跑）：`probe_cancelled_await.py` 7/7、`probe_cancel.py` 6/6、
`probe_cancel_interaction.py` 4/4、`probe_async_with.py` 4/4，`probe_async.py` 3.13 与 3.9
都是 **12/12**（新增 4 例在两版都过）。

### 23.5 3.9 的另一处旧缺陷（本轮量到，下一轮修）

3.9 的模糊测试（`vm_fuzz.py 150 7717`）在修好取消之后仍报出一个**与生成器无关**的旧缺陷：

```python
class Boom(Exception):
    pass

def run(mode):
    try:
        if mode == 0:
            raise ValueError('one')
        return 'clean'
    except ValueError:
        try:
            raise Boom('wrapped')
        except Boom as inner:
            return str(inner)          # 原生 'wrapped'；VM 打印 'one'
```

VM 的返回值是**外层那个 `ValueError` 实例本身**（`print` 出来正好是 `one`）。最小化对照
（`probe_narrow_nested_raise.py`）：

```
return_concat_of_bound     BAD    return_str_of_bound      BAD
assign_then_return_inside  BAD    return_concat_reversed   BAD
return_concat_of_literal   ok     no_outer_try             ok
```

即：**`except X as name:` 的处理器体里直接 `return`**（编译成 `POP_BLOCK; ROT_FOUR; POP_EXCEPT;
…清理…; ROT_FOUR; POP_EXCEPT; RETURN_VALUE`）时，第二次 `ROT_FOUR` 之后 `POP_EXCEPT` 弹出的位置
不对，`RETURN_VALUE` 拿到的是栈里残留的一个异常副本。3.13（异常表模式）同一段代码全对。

插桩轨迹（`probe_bind_trace.py`）显示**绑定本身是对的**（`STORE inner value=Boom`），错在返回槽。
把 3.9 编译出来的这段（`dis` 可读）按栈深度算一遍，就能定出唯一自洽的模型：

```
入口 D 份副本 → 24 DUP_TOP → 26 LOAD_GLOBAL → 28 JUMP_IF_NOT_EXC_MATCH → 30/32/34 POP_TOP ×3
       → 36 SETUP_FINALLY(level=D-3) → raise → 截断到 level → 再推 5 份（第二次入口）
       → 50…60 匹配/绑定/三次弹出 → 62 SETUP_FINALLY(level=…) → 64/66/68 求值 str(inner)
       → 70 POP_BLOCK → 72 ROT_FOUR → 74 POP_EXCEPT → 清理 → 82 ROT_FOUR → 84 POP_EXCEPT → 86 RETURN_VALUE
```

要求 72 与 82 两处 `ROT_FOUR` 都有 ≥4 项可转，且 86 弹出来的必须是那个结果：**唯一解是每次
handler 入口推 5 份、`POP_EXCEPT` 只弹 1 项**（弹掉的是 CPython 语义里的"上一层异常状态"）。
现在的块模式 `POP_EXCEPT` 却是"把所有与当前异常同一对象的尾部项都弹掉 + 必要时截断到
`handler_level`"，于是 82 处只剩 3 项，`ROT_FOUR` 越界旋转，`RETURN_VALUE` 拿到残留的
**外层 `ValueError` 副本**——和观测完全一致。下一轮按这个模型改（3.9/3.10 专属分支，
3.13 不经过它），再用 3.9 的 `vm_ops`/矩阵/语料/模糊测试回归。

### 23.6 一条排查纪律（本轮踩到的）

排查时看到"某个 `python.exe` 占满一个核、内存 800MB、命令行是 `tools\loop_all.py`"，就当成
自己上一轮的残留进程处理了——它其实是**别的项目**（相对路径命令行并不能证明归属）。此后只处理
自己启动并登记的 PID/作业；不属于本项目的进程一律不碰。

## 第 24 轮：native IR 的 Python 执行器（lowering 产物第一次真的能跑）

### 24.1 症状与一处必须先纠正的认知

lowering 后的模块在纯 CPython 下必然 `NameError: name '_pyo_native_tx_…' is not defined`：
唯一会安装这个 bridge 的是密封的 native loader（`pyo_sector.pyd`/`libpyo_sector.so`），
所以有 lowering 却没有执行器，**产物是跑不起来的**（`docs` 里一直记着这一条）。

先纠正一个细节：bridge 的签名**不是** `(blob, args)`，而是

```
bridge(route_name: bytes, arguments: tuple) -> value
```

* `route_name` 是 24 字节 BLAKE2s（`native_function_ir.py:1598-1613`），IR blob 在
  `NativeFunctionRecord.ir` 里，**不在调用参数里**；
* bridge 名是**按模块**生成的（`native_function_ir.py:258-265`），同模块所有被 lowering 的函数
  调同一个名字；
* `_android_module_island_facade` 也用同一约定（零参函数是 `bridge(route, ())`）。

### 24.2 做了什么

新增 `pyobfuscator/packaging/native_executor.py`（只加文件，不动生成器）：

* `parse_program` 复用 `parse_native_ir_v2`（`android_aot.py:3130-3365`）——静态校验不重写；
* `materialize_constant`/`decode_ir_value`/`encode_ir_value`：v2 的**规范有符号-幅值大整数**
  （`tag/保留位/size` 头；零只有一种编码；拒绝前导零与负零），与生成的 Cython 助手逐条对齐；
* `NativeIrExecutor`：36 条 IR 指令的栈机（LOAD/STORE/一元/二元/比较/四种跳转/RETURN/FAIL/NOP），
  四个能力（`compare_digest`、`blake2s`、`from_bytes`、`to_bytes`）按原生限制实现
  （2/4/8 字节、key ≤ 32、宽度必须容得下）；
* **失败语义**：任何 IR 失败都抛**裸的 `RuntimeError`**（`args == ()`）——不是子类、不带原因，
  和原生 reader 一致（`native/sector_win.c:73-78`，测试断言 `exc.args == ()`）；原因放在
  `NativeIrExecutor.last_error`，另有 `PYO_NATIVE_EXECUTOR_DEBUG` 环境变量可打印；
* `make_bridge`/`install_bridge`/`run_ir`/`records_by_route`：安装步骤与密封 loader 的那一步
  等价（`namespace[bridge_name] = bound_execute`）。

### 24.3 证据

`<PROJECT_ROOT>\native_executor_parity.py`（差分，不依赖任何原生工具链）：把
`examples/stress_native_core.py` lowering 后安装 bridge、执行**lowering 产物本身**，再与原文件对照：

```
lowered   : 7 ['clamp', 'classify', 'digest32', 'pack_word', 'parity_name', 'tags_equal', 'unpack_word']
fallbacks : 5 [('accumulate','external-read'), ('fingerprint','dynamic-call'), ('fold_bytes','external-read'),
               ('main','body-shape'), ('mix32','external-read')]
compared  : 24 direct calls + the module report
0 problems
```

即：产物自己的报告函数（`main()`，它混合调用被 lowering 的函数与回退到 Python 的函数）在两个
命名空间里输出**逐字节一致**；24 个直调（含跨 64 位的大整数、`0 << 1000`、负重复、负移位、
除零、非 2/4/8 字节的 `from_bytes`、超长 blake2s key）全部一致，其中 4 个必须失败的用例抛出的
正是裸 `RuntimeError`；bridge 契约本身（未知 route、非 bytes route、非 tuple 负载）也拒绝。

### 24.4 还没做

* 把安装步骤接进打包路径（`project.py` 里 `module_bridge_name` 那一段 + 一个显式开关），
  让 CLI 产出的 lowering 模块自带执行器；现在需要调用方显式 `install_bridge`。
* C 侧执行器（`.so`）实现同一份契约：`PYOFIR2` 载荷 + `PYOARG2`/`PYORES2` 信封；Python 版
  就是它的参照实现与差分对手。

## 第 25 轮：3.9/3.10 块模式的三个真缺陷（异步压力样本在 3.9 上也全绿）

23.5 定性了第一个（`POP_EXCEPT` 弹太多），这轮把它和另外两个一起修掉，三个都在 3.9 的
`async` 路径上，且都不是 3.13（异常表模式）会走的代码。

### 25.1 `POP_EXCEPT` 只该弹一项（23.5 的落地）

按编译出来的序列算栈深度，唯一自洽的模型是"handler 入口推 5 份、`POP_EXCEPT` 只弹 1 项
（弹掉的是展开器放的上一层异常状态）"。旧实现把"所有与当前异常同一对象的尾部项"都弹掉，
于是 `return` 在 `except X as name:` 里的形状（`… 72 ROT_FOUR; 74 POP_EXCEPT; 清理;
82 ROT_FOUR; 84 POP_EXCEPT; 86 RETURN_VALUE`）到第二次 `ROT_FOUR` 只剩 3 项，旋转出垃圾，
`RETURN_VALUE` 拿回**外层**异常的残留副本——`str(inner)` 打印出旧消息就是这么来的。
现在只弹一项；"处理器 prologue 没吃完的副本"仍由原来的恒等截断负责（只在 level 之上
**全是**该异常副本时才截断，不会动到结果）。

```
probe_narrow_nested_raise.py   7/7（修前 5 例 BAD）
```

### 25.2 `END_ASYNC_FOR` 不能只弹两项

3.9 的 `async for` 在迭代器耗尽时，`StopAsyncIteration` 经块模式展开进入 `END_ASYNC_FOR`，
而那里同样被推了 5 份副本；旧实现固定弹 2 项，剩下的副本就压在循环体算出来的结果**上面**，
于是 `[x async for x in ...]` 的 `RETURN_VALUE` 交回一个 `StopAsyncIteration` 实例：

```
consume          : 应为 [2, 4]，得到 StopAsyncIteration()
awaitable_paths  : sum([... async for ...]) → TypeError: 'StopAsyncIteration' object is not iterable
```

现在先把与栈顶同一对象的副本全部去掉，再弹掉异步迭代器；并且**不是** `StopAsyncIteration`
的异常改为继续向外抛（旧实现把 `async for` 里的真错误静默吞掉了）。

### 25.3 `WITH_EXCEPT_START` 认错了可调用对象

`with` 套在 `async with` 里时，handler 窗口里**同时有两个可调用对象**（外层管理器的
`__aexit__` 还留在栈上、以及本 handler 自己的 `__exit__`）。原来"取最近的可调用对象"取到了
外层的 `__aexit__`：它被再次调用、返回一个没被 await 的协程对象（真值）→ 清理走了"吞掉"分支
→ 异常再也没到外面的 `except`。插桩轨迹（`probe_aexit39_trace.py`）里能看到确有两次 `WITHEXC`
与 5 份副本：

```
WITHEXC main depth=7 stack=['method', 'method', 'ValueError'×5]
```

修法：`_vm_raise` 进入块处理器时记下块的种类（`frame.handler_kind`），`WITH_EXCEPT_START`
按协议名在候选里选（`with` → `__exit__`，`async_with` → `__aexit__`），名字对不上就退回原来的
"最近可调用对象"。

### 25.4 验证

```
probe_aexit39.py              6/6（修前 sync_with_outside BAD：aexit 跑了、sync-exit 没跑、异常丢失）
probe_async39_sections.py     7/7（修前 consume / awaitable_paths / cleanup_ordering 三处不一致）
examples/stress_async_demo.py 3.9 上 29/29 代码对象全量覆盖、与原生逐行一致 → SKIP_TARGETS_PY39 清空
vm_ops.py 3.9                 90/90；vm_matrix.py 3.9 17/17
```

（三个修复都不经过 3.13 的分支，但门禁两个解释器都重跑，数字见文末。）

## 第 26 轮：ABI 14 —— 最后一份明文索引表（`skip`）也按位次上掩码

第 25 轮修完三个块模式缺陷后，回头找载荷里还剩什么"结构性明文"。答案是一份**每帧的 `skip`
列表**：引擎要跳过的槽位（编译器发出来、引擎替换掉的那些指令）。它一直以升序小整数直接躺在
载荷里，读的人不用解密就能知道"这份字节码里哪些指令是脚手架"，还能把虚拟程序表和原始
字节码对齐。

### 26.1 做法

* `strength.encode_slots(values, key)` / `decode_slots`：第 `i` 项用 `operand_word(key, i)`
  掩码——也就是操作数从 ABI 12 起用的**同一套按位次调度**。这样每一项的掩码都不同（"整表一个
  XOR 常量"只要泄露一对明文/密文就能反推整表），列表重新排序后每个值都会变，而且解码不需要
  发布任何新材料：装载期用 `_VM_KEY` 现算（`_vm_decode_metadata` 里一次解完，热路径仍是普通 list）。
* ABI 记到 14（`runtime_abi.py` 的历史条目写了原因），`tools/vm_abi_check.py` 按产物自己的
  ABI 决定要不要解码 `skip`（旧产物保持原样，不误伤）。

### 26.2 独立证据（`test_abi14_evidence.py`，已进门禁）

用 harness 自己的独立解码器（`payload_tools.py`，不依赖生成器）读产物，断言三件事：

```
frames          : 3
stored entries  : 49 (frames whose stored values are out of range: 3)
restored entries: 49
0 problems
```

1. **按明文读会读出界**：三帧的存储值用"旧格式"解释全部越界——这正是这一层要的效果；
2. **按位次解回来是升序且在程序范围内**：`decode_slots(stored, key)` 得到引擎需要的形状；
3. **两次不同密钥的构建不共享存储值**：同源同编译器，明文相同，存储值必须不同。

（这份证据同时暴露了 harness 的一个前提：差分测试统一用 `obfuscate_payload=False`，也就是
key=0——编码仍按位次进行，但两次构建会完全相同。证据测试因此显式用发布默认值构建。）

## 第 27 轮：分层混淆的真相——不是"运行期 bug"，是**两个运行时挤在一个命名空间**

前几轮一直把 `examples/pure_vm_demo_vm.py`（未被跟踪的 CLI 产物）当作"嵌套产物的运行期缺陷"，
这轮把它查到了底，结论不同：**把已混淆的产物再混淆一层，本来就不可能对**。

### 27.1 症状与最小复现

```
B = vm(A)，A 是任意一个本 VM 的产物：
  A 自己跑             → 'OUT 5 ...'（正常）
  B 跑（脚本方式）      → IndexError: list index out of range
  B 跑（runner 方式）   → AttributeError: 'list' object has no attribute 'local'
```

最小复现只要十几行源码（`probe_nested_minimal.py`：小/中两个尺寸、payload 开关两种都试），
**任何** A 都能触发，说明与体积无关、是结构性的。

### 27.2 定位过程（每一步都是量出来的）

1. 在产物里按形状（不是按名字，名字每次构建都不同）注入边界检查，得到
   `frame='<module>' pc=831 program=831` → **帧指针走到程序表末尾之外**，而不是某条指令算错；
2. 用 harness 自己的解码器 + ABI 检查器的解码路径（解封 `_VM_SELECTOR`、按帧置换求逆、
   按位次还原操作数）把该帧尾部读出来：最后两个槽位就是 `RETURN_CONST`，**终止指令在**；
3. 给引擎的"指令执行完"检查点插桩，记录最后 25 个取指：

```
step (758, SUPEROP_3 …) → step (761, (83, [1])) → step (762, (83, [1])) → step (763, 越界)
```

即 `RETURN_CONST` **执行了两次却没有结束帧**——分发到的处理器是个空壳。

4. 为什么空壳：`_VM_SHARDS` / `_VM_SELECTOR` / `_VM_SHARD_OF` 这些**运行时自己的表**和
   "被虚拟化的那个模块"的全局变量**在同一个模块命名空间里**（这正是"虚拟化模块的 globals 就是
   模块的 globals"的实现方式）。把产物 A 喂给构建器，A 的模块级赋值（`_VM_SHARDS = [...]` 等）
   会变成外层产物的**载荷帧**，在外层命名空间里**逐条执行**，于是把外层的分派表覆盖成了 A 的表
   ——两套 id 空间互不相干，外层引擎随后按错误的表分发，`RETURN_CONST` 落到空壳分支，
   帧就一路走到表尾。

而 `_VM_*` 这些名字**不能改名**：它们是 `ABI_CONSTANT_NAMES` 里声明的对外契约（第二实现、
检查器都按这些拼写读），所以"加一层前缀躲开冲突"这条路本来就不通。

### 27.3 修法：按契约拒绝，而不是产出一个跑不起来的产物

`pyobfuscator/vm/transform.py` 在编码前检查**模块级绑定**是否与运行时接口重名
（`_runtime_interface_clash`：只看模块级 Assign/AnnAssign/AugAssign/def/class/import/for/with/
except 目标；函数内的局部绑定、类属性、字符串、只读引用都不算），命中就抛 `VMScopeError`，
消息里点名冲突的标识符并说明原因（"两个运行时共用一个命名空间，内层会覆盖外层的分派表；
请分层源码，而不是分层产物"）。

全仓库扫描：`examples/`、`test/`、`tools/` 里只有那一个未被跟踪的产物会被拒——没有误伤。

### 27.4 证据（`test_layering_evidence.py`，已进门禁）

```
reads-only module: built and matched      # 只在函数里读接口、把接口名当字符串/字典键、类属性里用
artifact source  : refused by name        # 手写的 artifact 形状 + 真实产物，消息里点名冲突项
0 problems
```

门禁数字见文末。

## 第 28 轮：ABI 15 —— 帧的**结构表**（异常表 + 指令编号置换表）不再明文

第 26 轮把"最后一串明文索引"（`skip`）掩掉了，但载荷里还剩两张**控制流结构表**是明文整数：

* `exctable`：每帧的 `try/except` 骨架（哪些槽位在保护区内、跳去哪、栈深度、要不要 lasti）——
  读到它基本等于读到这一帧的控制流图；
* `perm`：这一帧把指令编号怎么排（ABI 13 的置换本身）。

两者都是整数列表，所以**第 26 轮那套按位次调度可以原样复用**：用**帧自己的 `opmask`**（操作数
本来就要用它，不算新发布材料）作密钥，递归按位次掩码（`strength.encode_table`，自逆）。
装载期解码一次（`_vm_decode_metadata`），所以 `_vm_raise` 与分派表构建读到的仍是普通 list。

校验器（`tools/vm_abi_check.py`）按产物自己的 ABI 决定要不要解码——并且必须在**读 `perm`
之前**解，否则"是不是置换"这一项会先失败（这轮就是这么踩了一次，注释里记了顺序要求）。

### 证据（`test_abi15_evidence.py`，已进门禁）

```
frames          : 4
tables verified : 4 permutations, 4 exception tables
0 problems
```

四项断言：按明文读时置换表**不是**置换、异常表的值**超出**程序范围（这一层要的效果）；
用帧自己的 `opmask` 解回来正好是 id 空间的一个置换、且异常区间满足 `0 ≤ start ≤ end ≤ size`；
解码自逆；两次不同密钥的构建不共享存储值。

## 第 29 轮：ABI 16 —— 程序表的**存储顺序不再等于执行顺序**

这是"位置层"里最大的一层：此前把载荷解开，程序表就是**按执行顺序**排列的指令流，一行一条指令。
现在每帧的表按构建置换，每条目带**显式后继**（`next`），引擎顺着链走——顺序要么沿链恢复，
要么就什么也读不出来。

### 29.1 做法

* 编码器在构建帧时**记录哪些操作数是槽位索引**：只有跳转（`JUMP_TARGET`/`SEND_TARGET`）的第一
  个操作数是索引，其余（常量槽、名字下标、参数个数、调用几何）都是数据。记录成**与操作数同形的
  掩码树**，于是超算子融合时两者可以按成员逐一对齐合并，代码不需要知道跳转落在哪个成员里。
* 生成器（builder）在**融合之后、封掩码之前**做置换：算出保留下来的槽位、抽一个置换、
  用显式后继把每个条目串起来，并把这些绝对量一起搬过去——掩码树指向的跳转目标、异常表、
  行号表、以及"帧从哪开始"（`entry_slot`，用该帧自己的第一个掩码字保护）。
* **占位槽消失**：被丢掉的指令以前保留一个 NOP 占位来"让索引仍然有意义"，现在有显式后继就不
  需要了，指向占位槽的索引前移到下一条真实指令——这正是引擎以前在运行期做的事。`skip`
  字段随之退场（第 26 轮那一层被更强的一层取代）。
* **异常表从"区间"变成"按槽位数组"**：置换后的程序没有区间可查（同一 region 的槽位被打散，
  `start <= slot < end` 已无意义）。改为 `handlers`（去重后的行）+ `handler_at`（每个槽位指向
  哪一行，`-1` 表示没有），运行期 O(1) 查表——顺带把区域结构从载荷里拿掉了。

### 29.2 过程中修掉的两个真缺陷（都是这一层暴露出来的）

1. **入口被当成 0 号槽**：置换后"从哪里开始"不再能由 0 推出 → 用 `entry_slot` 显式给出。
   第一版写成"只要帧没挂起就重设 pc"，结果**驱动侧已经把处理器入口选好了的抛出**被覆盖，
   帧重启而不是运行处理器（症状：`g.close()` 后 finally 不跑，报告
   `generator ignored GeneratorExit`）。改成**只在帧第一次进入时定位**（新增 `entered` 槽）。
2. **回溯行号走的是存储顺序**：行号表里 0 表示"与上一条同源行"，运行期原来靠**向前回退**找
   非零项——置换之后"上一条"是随机指令，多行语句就会报出别的行。改为**构建期把 0 解析掉**，
   运行期直接取值。

### 29.3 证据（`test_abi16_evidence.py`，已进门禁）

```
frames                 : 4
chains that cover all  : 4        # 每条链恰好走遍每个槽位一次，终止于 -1
frames out of order    : 4/4      # 存储顺序确实不是执行顺序
0 problems
```

另外四项断言：起点在程序内；跳转与处理器入口都在程序内、每个映射到行的槽位得到的行都在范围内；
两次不同密钥的构建不共享后继序列；以及**没有丢东西**（链覆盖全部槽位 ✓）。

## 第 30 轮：Python 层的**功能**增强（脚本绑定 + 并发）+ 强度参数集中

这一轮换方向：不再堆"位置层"的强度，而是给 Python 层**加能力**，并把所有强度参数收到一处。

### 30.1 脚本绑定（ticket）：产物只在拿得到票据的环境解得开

参考同类工具的做法（PyArmor 的 script binding：把脚本绑到机器/到期日），把**票据混进载荷密钥**：

* 构建：`obfuscate_source(..., ticket='...', ticket_env='PYO_VM_TICKET')`
  （CLI：`tools/vm_obfuscate.py --bind <TICKET> [--bind-env NAME]`）。票据只混进**载荷密钥**，
  发布出去的 `_VM_KEY` 保持原值——装载期读环境变量里的票据、算出同一份偏移、自己异或回去。
* 校验**不额外发布任何东西**：票据不对 ⇒ 密钥不对 ⇒ 第一块明文就不对 ⇒ 载荷完整性标签拦下，
  裸 `RuntimeError` 失败关闭。这同时意味着**票据要有足够熵**（8 位日期可以被离线穷举）。
* 踩到并修掉的一处：装载期只把混票后的密钥留在局部变量里，而描述性字段的解码读的是模块全局
  `_VM_KEY`——票据对了也起不来。现在装载期把**有效密钥写回** `_VM_KEY`，下游全部一致。

证据（`test_ticket_evidence.py`，已进门禁）：

```
unbound         : same as native
bound/no ticket : rc=1 (fail closed)
bound/wrong     : rc=1 (fail closed)
bound/right     : same as native
0 problems
```
另外两条：产物文本里不出现票据明文；换票据会改变产物。

### 30.2 并发：虚拟化代码在多线程下**可以**同时跑（已验证的能力）

帧是每次调用独立的、异常 shim 是线程局部的、懒写的缓存是原子赋值——但这些都是推断，
所以写了差分证据：四个线程同时猛打同一批虚拟化函数（含生成器、含抛异常并 `finally` 的帧），
与原生逐字节对比。现在是**门禁套件** `test_threads_evidence.py`：

```
threads: OK
```

### 30.3 强度参数集中到 `pyobfuscator/vm/knobs.py`（**中文注释**）

以前这些数散在 `handlers.py` / `strength.py` / `builder.py` 里：分片数、诱饵分支数、
超算子数量与最长组、句柄克隆变体数、掩码分块大小、诱饵分片数、载荷分片数、是否去名化、
是否反跟踪、每帧掩码抽样上界、以及密钥调度常量。现在**只改 `knobs.py` 一处**，
各模块从它取初值（`handlers.SUPEROP_COUNT = _SUPEROP_COUNT` …），本地的测试覆盖仍然有效
（`H.SUPEROP_COUNT = 0` 这类探针照旧工作）。文件里每个参数都写了：控制什么、默认值、调大的代价；
并注明**哪些东西故意不是参数**（载荷格式是契约，按 ABI 版本管理）。

### 30.4 Python 层还能怎么增强（脑暴，按"价值 × 成本"排序）

1. **按帧懒解码**：装载期只解 schema 与入口，帧的程序表/常量在首次执行该帧时才解——
   启动更快、常驻明文更少；成本是要在 loader 里加一层与"程序表按帧置换"配合的缓存逻辑。
2. **native IR 子集扩容**（Python 与 C 两侧同步）：`while` + `break/continue`、元组/多返回值、
   更多白名单能力。这是 native 线**最大的功能增量**：可直接被原生执行的部分变大。
3. **包级虚拟化 + 单运行时**：现在一个文件一份运行时、一份密钥；改成整个包共享一份，
   体积与密钥只付一次；成本大（导入钩子、模块注册表、跨模块帧命名）。
4. **可调试构建模式**：行号已经能对齐原生；再加一层 `set_trace`/`pdb` 兼容，
   让"要不要牺牲可调试性"变成一个显式选择，而不是默认代价。
5. **执行审计钩子**（可选、与反跟踪互斥）：每次虚拟化调用回调一次，供审计/教学。
6. **解码结果磁盘缓存**（带票据绑定）：冷启动更快；代价是缓存本身成为新的攻击面，
   要做就得连完整性一起设计。
7. **装载期自校验加固**：现在校验完整性标签与分派表不变量；可以再加"处理器表覆盖每个槽位且
   每个分支可达"的装载期断言（校验器已经会查，但那是离线工具，不是运行期）。

### 30.5 native IR 的 Python 执行器接进打包路径（上一轮的欠账，本轮补完）

* `pyobfuscator/packaging/project.py`：新增 `native_python_executor` 参数与
  `_install_python_executor(module_source, lowering)`——当 lowering 产出 records 时，把
  `executor_source(...)` 生成的解释器插进该模块源码（插在 docstring / `from __future__` 之后）。
* `obfuscator.py`：新增 `--native-python-executor`（构建期选择；运行期**不会**静默回退，
  失败仍是裸 `RuntimeError`）。CLI 帮助文本保持英文——中文在这里会被控制台代码页打成乱码。
* 证据（`test_native_executor_wiring.py`，已进门禁）：`pack_word` 被 lowering 后，
  经过接线的模块**不需要 .so 就能跑**（返回 `b'\x00\x00\x10\x92'`）；没有 records 的模块
  原样返回；CLI 选项与打包参数都存在。
* 另一条独立证据（`test_native_executor_emitted.py`）：同一份 lowering 产物分别用**包内**
  与**发射出来**的执行器运行，24 次调用（含 4 个必须拒绝的）两边一致，0 problems。

## 第 31 轮：能不能调用项目里已有的变换（平坦化/重命名/加密/完整性/死代码）？

可以，而且**必须先修一个真缺陷**——项目自带的管线在这之前是坏的。

### 31.1 先量清楚：整条管线 vs 单个变换

用户的方向是"先 VM 后平坦化"。先按现状量（20 行源码，CPython 3.13）：

```
整条 obfuscate()（CFF+字符串仓库+垃圾块+完整性+反分析+函数级 VM…）
        adaptive : 20s / 1.67 MB      但 6/6 个种子**运行结果都是错的**（见 31.2）
        maximum  : 143~167s / 9.9 MB
把整条管线的产物再喂给 VM：98s / 60 MB，运行期 RuntimeError（管线注入的守卫不能被虚拟化）
单变换 ControlFlowFlattener：0.5s / 458 KB（adaptive）、1.2s / 896 KB（maximum）——都正确
全量 VM：0.4s / 229 KB——正确
```

结论：**"整条管线套 VM"不是可行组合**（慢、巨大、而且运行期守卫会炸）。可行的是把**单个变换**
当积木来串。

### 31.2 顺带修掉的真缺陷：重命名把"属性名"当成"局部名"改写

整条管线在 adaptive 档 **6 个种子 6 次全坏**：

```
AttributeError: 'dict' object has no attribute '_xquzuyuoazbonsicp'
```

最小复现（真正的触发条件）：**形参/局部名与字典方法同名**，而别处对这些方法做属性访问——

```python
def build(items):                      # 形参叫 items
    out = {}
    for item in items: out.setdefault(item, []).append(item)
    return {k: sorted(v) for k, v in out.items()}   # ← out.items() 被改成 out.<重命名后的 items>()
```

`out.values()`、局部变量 `values`/`items` 同理。根因在
`transforms/structure/rename.py` 的 `visit_Attribute`：它有一条"只要属性拼写在重命名表里、
且接收者也是个被重命名的名字，就改属性"的规则——**属性名与局部变量名没有任何关系**。
现在删掉这条不成立的规则：成员重命名只在**接收者类型已知**（`_member_map_for_receiver`）
或**正在改写的类内部**（`self`/`cls`）时发生，其余一律保留拼写。

证据（`test_rename_attr_evidence.py`，已进门禁）：4 种撞车形状全部与原生一致；
正向对照确认模块级名字仍被重命名（没有退化成"什么都不改"）。修前 6/6 坏 → 修后 0/6。

### 31.3 组合层（新）：`pyobfuscator/vm/compose.py` + CLI 开关

* `flatten_source(source, seed, profile)`：只跑项目自己的 `ControlFlowFlattener`，
  不加密字符串、不插垃圾块、不加完整性守卫——所以它**快且能被再虚拟化**；
* `compose(source, order=...)`：`flatten-then-vm` / `vm-then-flatten`，未知顺序抛 `ValueError`；
* `tools/vm_obfuscate.py`：`--flatten {off,adaptive,maximum}` 与
  `--flatten-order {before,after}`（默认 `before`）。

实测（同一份源码，两个方向都正确）：

```
cff-only (adaptive)  : 0.5s  /  458 KB   OK
cff-only (maximum)   : 1.2s  /  896 KB   OK
vm-only              : 0.4s  /  229 KB   OK
flatten→vm（先平坦化）: 3.2s  /  2.1 MB   OK   ← 载荷里就是状态机字节码
vm→flatten（先 VM）   : 63.6s / 26.8 MB   OK   ← 要平坦化整个引擎，慢一个数量级
```

**所以默认推荐 `--flatten-order before`**：先平坦化源码再整体虚拟化，既便宜又是"平坦化+虚拟化"
两层叠加；`after` 适合"产物已经生成、只想再压一层"的场合。

证据：`test_compose_evidence.py`（已进门禁）——cff-only（两档）、vm-only、两种顺序全部与原生一致，
且未知顺序被拒绝。

### 31.3.1 单 flatten CLI：`tools/flatten_obfuscate.py`

与 VM CLI 同一套用法，但只跑平坦化（不虚拟化、不加密字符串、不插垃圾块）：产物是**普通 Python**，
既能直接跑，也能再喂给 `tools/vm_obfuscate.py`。

```powershell
python tools/flatten_obfuscate.py examples/pure_vm_demo.py --profile maximum
python tools/flatten_obfuscate.py examples/pure_vm_demo.py --report-only      # 只看账，不写产物
python tools/flatten_obfuscate.py examples/pure_vm_demo.py --check            # 产物 vs 原生差分自检
python tools/flatten_obfuscate.py examples/pure_vm_demo.py --dims 30 --retable 2 --shape mixed
```

四层强度都能在命令行临时覆盖（`--dims N`、`--detours N`、`--shape {if,table,match,mixed}`、
`--retable N`、`--runtime/--constant-detour-condition`），默认值仍在 `core/config.py` 里集中定义；
`--report JSON` 写的是**实际生效**的口径（`CFG_*` 的原名）与统计（摊平函数数、状态数、绕路块、
描述符数、体积放大倍数），`--check` 用真实进程比退出码与 stdout。

覆盖 B/C/D/E 四层的**独立**证据（已进门禁）：

* `test_flatten_evidence.py`：12 个形状各异的程序 × 3 遍口径（adaptive / maximum / **极端口径**
  `dims=5 + detours + retable=2`）× 3 个种子，逐字节与原生对照；
* `test_flatten_features_evidence.py`：8 个"每层单独打开"的口径，验指纹（层真的生效）+
  差分 + 对照（all-off 不得出现任何一层指纹）；
* `test_flatten_cli_evidence.py`：真起进程跑 CLI，验退出码（0/2/1）、`--report` 的 layers/stats、
  自检的负面对照（行为确实不同必须 MISMATCH）、latin-1 源码（PEP 263）、输入文件不被改动。

两个已知坑（都由上面的套件抓出并修掉）：

* **E 的旋转方向**：读侧是 `(逻辑位 + 旋转量) % 表长`，所以搬数据必须是**右旋**；写成左旋时
  只要 `CFG_RETABLE_EVERY` 不整除车道表长（如 2/4），触发点的旋转量 mod 16 不再恒为 0，
  运行期就会解错"下一个块"（表现为 `RuntimeError`）；
* **B 的 N 路拆表**：`CFG_STATE_DIMENSIONS = N` 是 N-1 张车道表（每张表一路独立数据），
  车道掩码为 0 时才允许整条边不带"lanes"——判据必须是**掩码非零**，不能是"下标非零"。

### 31.4 你调高的两个参数以前**没有被兑现**（本轮修掉）

`knobs.py` 里把 `SUPEROP_COUNT` 调到 128、`CLONE_VARIANTS` 调到 32 之后，两个证据套件立刻报错——
因为它们测的是"这个参数说的话算不算数"：

* `clone evidence`：`8 spellings for CLONE_VARIANTS=32` —— 克隆器只有 **7 种重写样式**（+原文 = 8），
  所以 8 以上怎么调都只有 8 种。现在把它做成**两个轴的乘积**：先把值绑定到局部名（这一步保证
  等价，因为原来的 `stack.append(X)` 也是先求值再压栈），再用 7 种压栈拼写之一
  （`append`/`extend([..])`/`extend((..,))`/切片赋值/`+=`/`__iadd__`/切片拼接），并以临时名的
  拼写作第二轴。实测：`CLONE_VARIANTS=32` → **恰好 32 种**，且原文仍是其中之一。
* `superop evidence`：`every seed chose the same fusion assignment` —— 当候选池小于
  `SUPEROP_COUNT` 时（小程序就是这种情况），每个种子都会选走**全部**候选，于是"选哪些"必然相同；
  但**布局**不该相同：现在融合体槽位按种子打乱，且声明列表按槽位顺序输出，于是同一份源码的
  两次构建在"哪个融合形状占哪个槽位"上不同（这正是词汇表层的意义）。

两处修复都过了两个解释器的门禁；`knobs.py` 现在名副其实。

## 第 21 轮之后：还没做完的事

* **已修**：`async with` 的清理路径（第 21 轮：`SEND` 的第二个操作数不是"跳转标志"，它就是跳转
  增量本身）、任务取消时 `CancelledError` 逃出 `except`（第 23 轮，见上，两个解释器都修）。
  两个压力样本 `stress_protocol_demo.py`、`stress_async_demo.py` 都已从 `SKIP_TARGETS` 移出
  ——现在是**被测目标**，不再是跳过项。
* **待修（已定性，第 23.5 节）**：3.9 块模式下 `except X as name:` 处理器体里直接 `return`
  时返回槽错位——**第 25 轮已修**（`POP_EXCEPT` 改为只弹一项），并连带修好
  `END_ASYNC_FOR`（`async for`/异步推导式）与 `WITH_EXCEPT_START`（`with` 套 `async with`）
  两个同族缺陷；`stress_async_demo.py` 在 3.9 上重新成为被测目标。
* **native IR**：Python 执行器已完成（第 24 轮）；还差接进打包路径与 C 侧（`.so`）实现。
* **强度面**：编号置换（ABI 13）、操作数按位次掩码（ABI 12）、`skip` 掩码（ABI 14，已被取代）、
  结构表掩码（ABI 15）、**程序表存储顺序置换 + 显式后继（ABI 16）** 都已完成。位置层到这里
  基本见底：载荷里已经没有"顺着读就是执行顺序/结构"的表了。
* **`.so` / native**：Python 执行器已进门禁；还差接进打包路径与同契约的 C/`.so` 实现。
* **`.so` / native**：`packaging/android_vm.py` 仍只有契约（`ANDROID_VM_ABIS = {cp39, cp313}`、
  dialect/digest），没有解释器；native IR 的 lowering、线上格式与**Python 执行器**都已就位
  （第 24 轮），缺的是同一契约的 C 实现（`.so`/`.pyd`）与打包路径的接线。
* **内省**：`sys.exc_info()` 与 `exc.__traceback__` 已在第 14 轮补齐（处理器上下文 + 用户级回溯，
  行号精确到原生一致）。
* **载荷可读面**：`names`/`varnames`/`freevars`/`cellvars` 与字符串常量在 ABI 10 已编码，载荷
  **schema 键**在 ABI 11 已编码；剩下的可读面只有字段顺序与数值分布本身。
* **操作数编码**：ABI 12 起是按位次的掩码（`operand_word(key, index)`），不再是每帧一个固定掩码；
  指令编号在 ABI 13 起按帧置换。
* **语料**：真实验证数与"环境性一致失败"数分开计数（后者是仓库自带 `test_*.py` 需要原生工具链或
  临时资源、两侧同样失败），任何**不一致**都必须让门禁非零退出。
* **语料**：现在 5 个真实验证 / 0 不一致，36 个环境性一致失败（仓库自带的 `test_*.py` 需要原生
  工具链或临时资源，两侧同样失败，已单独计数而不是算作通过）。

（`async_exception` 这一条在这轮末尾已随异常相关修改消失：两个解释器的 `probe_async.py`
都是 8/8。）
### 11.6 真实文件语料的第 5 个失败：嵌套产物（harness 交互，非语义缺陷）

`vm_corpus.py` 里有一个用例把**已经混淆过的产物再混淆一遍**（1.4 MB 的
`examples/pure_vm_demo_obf.py`，其内容由同一轮里的 `build_pure_vm_demo.py` 用例重新生成）。
这一轮它开始报 `IndexError: list index out of range`（内层产物自己的 pc 跑出程序范围）。
它是"用例 A 的输出当作用例 B 的输入"的交互：A 用当前构建器重写输入，B 再把它虚拟化一层，
体积与嵌套深度都翻倍。其余 27 个真实文件用例照常通过，两个解释器的语义、操作码族、async、
类钩子、异常族、ABI 一致性都不受影响。这项工作留作下一轮：要么把该用例的输入固定成
签入的副本，要么让嵌套产物的深度上限显式化。

## 验证方法（每轮必跑）

一条命令跑完全部门禁（两个解释器各一次）：

```powershell
python -u <PROJECT_ROOT>\gate.py 313            # 全部通过 -> GATE PASS (313)
python3.9 -u <PROJECT_ROOT>\gate.py 39
```

`gate.py` 逐项跑：3.13 语义矩阵 17/17、3.9 语义矩阵 17/17、调用形态 10/10、操作码族差分
**101/101（3.13）/ 87/87（3.9）**、async **8/8（两个版本）**、类钩子 **5/5（两个版本）**、
`except*` **16/16**、强度/克隆/超算子/加固/反分析/去名化/分派形态七套证据、真实文件语料
（**只统计两边都成功且逐字节相同的用例**，环境性一致失败单独计数）、ABI 契约一致性。

**第 12 轮结束时的门禁状态**：两个解释器都 `GATE PASS`（见 12.6）。

单独跑某一项：

```powershell
python -u <PROJECT_ROOT>\vm_matrix.py       # 语义矩阵 17/17
python -u <PROJECT_ROOT>\vm_ops.py          # 操作码族差分 105/105（3.9 是 90/90）
python -u <PROJECT_ROOT>\probe_async.py     # async 12/12（3.9 也跑，同样 12/12）
python -u <PROJECT_ROOT>\probe_star.py      # except* 19/19（3.11+）
python -u <PROJECT_ROOT>\probe_opnames.py   # 算子词表是否已去名化
python -u <PROJECT_ROOT>\native_executor_parity.py  # native IR 执行器差分
python -u <PROJECT_ROOT>\test_abi15_evidence.py      # ABI 15：结构表（处理器数组/置换表）掩码
python -u <PROJECT_ROOT>\test_abi16_evidence.py      # ABI 16：程序表存储顺序 ≠ 执行顺序
python -u <PROJECT_ROOT>\test_layering_evidence.py   # 分层契约：产物源被拒、只读接口的模块照常
python -u <PROJECT_ROOT>\vm_corpus.py       # 真实文件差分 9 通过/0 不一致（3.9 是 6/0）
python -u tools\vm_abi_check.py 产物.py     # ABI 契约一致性（当前 ABI 16）
```

一条命令跑全部门禁：`gate.py 313` 与 `gate.py 39`（本轮的结论分别是 `GATE PASS (313)`
与 `GATE PASS (39)`，各 26 个套件全通过，ABI 检查 `CONFORMANT`）。

三条铁律：差分矩阵必须两个版本都 17/17；覆盖率靠度量而不是假设；
`scope='all'` 必须拒绝部分覆盖（未实现的 intrinsic 也走拒绝路径，而不是静默空操作）。

## 解释器可插拔（目标项 4：契约已机器可校验）

ABI v8 的载荷是纯数据格式：帧记录 + 指令词表 + id 空间。`tools/vm_abi_check.py`
**不依赖生成器**，只从产物自身的模块级常量出发，独立解码载荷（分块掩码 →
完整性标签 → JSON）并逐项校验契约：

```
artifact   : <PROJECT_ROOT>\abi8.py
abi        : 8
exception_mode: table
frames     : 2
handler_keys_available: 214
handler_keys_used: 41
superops   : 17
violations : none
result     : CONFORMANT
```

校验项：ABI/版本字段、`_VM_SELECTOR` 是 id 空间的置换、分片表覆盖每个槽位且分片
函数存在（含参数个数）、程序里每个 id 都在选择器范围内、跳转/异常表/步过槽索引都
在程序内、每个用到的处理器词都有可达分支、每个融合对都有对应函数体
（`_VM_SUPEROP_BODIES` 里按位置解析）。任何一项不满足即 `REJECTED` 并以非零码退出
—— 这就是将来 `.so` 侧必须满足的同一份契约。运行时内部标识符的拼写**不属于**契约：
它每次构建都不同，契约只保证 ABI 常量与载荷格式不变。
