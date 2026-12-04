# 静态可折叠性审计（"零抗性却占体积"的机制）

审计对象：`<PROJECT_ROOT>` 整条管线 `pyobfuscator.core.pipeline.obfuscate()` 的产物。
本文的每一个数字都能用 `<PROJECT_ROOT>` 下的探针复现，命令写在每节末尾。

被测产物（都是同一份代码在改动前构建的，作为"消除前"基线）：

| 产物 | 源码 | 档位 | 大小 |
| --- | --- | --- | --- |
| `_anchor_artifact_preanchor.py` | `test_pipeline_evidence.PROGRAMS['strings_in_functions']` | adaptive | 1.60 MB / 11,313 行 |
| `_cls_max_preanchor.py` | `_cls_fixture.py`（12 行的类） | maximum | 7.34 MB / 49,467 行 |

---

## 0. 结论摘要

1. **上一轮"32% 字节是零抗性"的结论是错的**，原因是审计口径不严：把**运行期会被反复重绑定**的
   状态名当成了静态常量。换成"整个模块只被绑定一次才算常量"的保守口径后，可折叠字节从
   **28.7% 掉到 0.1%**（7.34 MB 产物里 5,090 字符）。
2. 真正**零抗性**的机制只有**锚点异或** `_nzi ^ expr ^ _nzi`：它是代数恒等，而且 `_nzi`
   本身还是模块级字面量。maximum 产物里 41 个锚点站点 **41/41 全部可消去**，
   字符账 1,414 / 7,339,847 = **0.019%**。已消除（管线改为 `anchor=False`）。
3. "可折叠 MBA 掩码"被高估了三个数量级：真正可折叠的是**整数编码的内层算术**
   （`(a << s) | r`、`((e - o) * inv) & mask`、`a ^ b ^ c`），合计 1,838 站点 / 3,676 字符
   = 0.05%。它同时是"不让常数以字面量出现"的唯一屏障，是否一并消除见第 4 节。
4. **常量下标池查找 / 明文表不是零抗性**：保守口径下可折叠站点为 **0**，因为那些表在运行期
   被重绑定（下标写入）之后才被读。明文表 77 张 / 248,546 字符（3.4%）是这些运行期表的
   **初值**，不承载源码常数——实测源码里的字符串在产物里查不到（见第 3.3 节）。

---

## 1. 方法：三支探针

| 探针 | 它回答的问题 | 口径 |
| --- | --- | --- |
| `probe_fold_cancel.py` | 哪些掩码**不需要知道密钥**就能代数消去？ | 同句 `(v ^ m) ^ m`、同块 `carrier = v ^ m; t = carrier ^ m`、同块 `(v + m) - m` |
| `probe_foldable_deep3.py` | 一轮常量传播能算出多少字节？ | **只有"全模块恰好一次 Store"的名字**才算常量；有下标写入的表不算常量 |
| `probe_size_account.py` | 产物字节花在哪类节点上？ | 按 AST 节点类型统计字符数（前缀和取片段，O(1)/节点） |

对照用的**旧口径**是 `probe_foldable_deep2.py` / `probe_foldable_audit.py`：它们取
"第一次字面量赋值"就当成常量，因此把滚动状态误判为常量。

复现命令：

```powershell
& python -u <PROJECT_ROOT>\probe_fold_cancel.py     <PROJECT_ROOT>\_cls_max_preanchor.py
& python -u <PROJECT_ROOT>\probe_foldable_deep3.py  <PROJECT_ROOT>\_cls_max_preanchor.py 6
& python -u <PROJECT_ROOT>\probe_foldable_deep2.py  <PROJECT_ROOT>\_cls_max_preanchor.py 6   # 旧口径（虚报）
& python -u <PROJECT_ROOT>\probe_size_account.py    <PROJECT_ROOT>\_cls_max_preanchor.py
& python -u <PROJECT_ROOT>\probe_plain_tables.py    <PROJECT_ROOT>\_cls_max_preanchor.py
```

---

## 2. 口径修正：为什么 28.7% 是假的

旧口径把模块级 `x = 32719073333477815` 记进环境后就不再更新，于是

```python
_dhnazmzoowzfbnm = 32719073333477815
_dhnazmzoowzfbnm = (_dhnazmzoowzfbnm ^ ...) * 7530092835793 + ... 
_dhnazmzoowzfbnm = (_dhnazmzoowzfbnm ^ ...) * 7530092835793 & 2305843009213693951
```

被当成"已知常数"，后面所有引用它的表达式都被算成可折叠。实测这个名字在产物里
**被重绑定 114 次**（`Select-String -Pattern '^\s*_dhnazmzoowzfbnm\s*='`，另一个
`_scgezsfvnlourae` 也是 114 次）——那是运行期滚动的口令/漂移状态，依赖它的表达式
**对静态折叠是有抗性的**。

把这类名字全部剔除后的真实数字（7.34 MB 产物）：

| 口径 | 可折叠站点 | 字符 | 占文件 |
| --- | --- | --- | --- |
| 旧（把滚动状态当常量） | 45,545 | 2,103,659 | **28.7%** |
| 新（只认"仅绑定一次"的名字） | 1,879 | 5,090 | **0.1%** |

新口径同时报告：被拒的可变绑定 107 个，静态环境只剩 2 个名字 + 26 张表。

---

## 3. 逐机制结论

### 3.1 锚点异或 `_nzi ^ expr ^ _nzi` —— 零抗性，已消除

* **可折叠性**：代数恒等（`x ^ a ^ a == x`），而且 `_nzi` 是模块级字面量
  （产物 L72：`_nzi = 328852572002695`，仅此一次绑定），连"猜密钥"都不需要。
* **体积账**（maximum 产物）：41 站点 / 1,414 字符 = **0.019%**。
  样例：`_nzi ^ 1477 * 19 + 14 ^ _nzi`、`_nzi ^ (27796 ^ 30015 ^ 4536) ^ _nzi`。
* **动作**：`pyobfuscator/core/pipeline.py` 三处 `IntegerObfuscator(...)` 改为
  `anchor=False`；内层整数编码保留（见 3.2）。
* **A/B**（`probe_anchor_ab.py`，同一源码/同一 seed，只切 `anchor` 开关）：

  | | 锚点站点 | 可折叠字符 | 产物 |
  | --- | --- | --- | --- |
  | `anchor=True`（改前） | 7 | 995 | `_ab_before.py` |
  | `anchor=False`（改后） | **0** | 891 | `_ab_after.py` |

  真实工程产物上的同一笔账（`examples/photo_stats.py`，maximum，seed 1）：

  | | 字节 | 锚点站点 |
  | --- | --- | --- |
  | 改前 `photo_rebuild4.py` | 19,808,060 | 301 |
  | 改后 `photo_final.py` | 19,755,169 | **0** |
  | 差额 | **−52,891（−0.27%）** | −301 |

  顺带消掉了这一类缺陷：锚点名曾经出现在 `def f(x=_anchor ^ ...)` 的默认值里而模块级
  从未绑定（`NameError`），现在不再产生锚点名。

### 3.2 "可折叠 MBA 掩码" —— 真实规模 3,676 字符，不是 1.37 MB

旧口径报出的 25,578 站点 / 1,373,551 字符（18.7%）来自 3.1 节那个错误前提。
真实可折叠的是整数编码的内层算术，形状：

```
_nzi?(消掉后) → (77462 ^ 48579) - 995、((263254 ^ 245041) - 302) // 19、
                (1152 << 5 | 24)、((encoded - offset) * inverse) & mask
```

* **体积账**（maximum 产物）：1,838 站点 / 3,676 字符 = **0.05%**。
* **保留理由**：它是"常数不以字面量出现"的唯一屏障——`grep 42` 找不到 42，
  虽然一条常量传播就能算回来。要不要为了 0.05% 的体积换掉这层屏障，属于产品取舍。
* **数据流屏蔽（DataflowShield）的 `carrier = v ^ m; target = carrier ^ m`** 属于
  3.1 同型的"可消去恒等"，但在这两份产物里 **0 站点**——它按 profile 跳过了这些小模块。
  一旦它在真实工程里生效，同样应当按"可消去"处理。

### 3.3 常量下标池查找 / 明文表 —— 不是零抗性，保留

* **可折叠性**：保守口径下 **0 站点**。池表在运行期被重绑定（存在 `t[i] = ...` 下标写入），
  读到的值依赖运行期状态，静态折叠拿不到。
* **体积账**：明文可 `literal_eval` 的表 77 张 / 10,644 个元素 / 248,546 字符 = **3.4%**；
  它们是运行期表的**初值**（描述符/码本/通道数据），不是源码常数。
* **是否泄漏源码常数**：不泄漏。以 `strings_in_functions` 一例，产物里
  `'small'`/`'none'`/`'OUT'` 出现 **0 次**（`'big'` 的 7 次命中全是 `to_bytes(2, 'big')`
  这类字节序实参）；maximum 产物里 `'OUT'` 也是 0 次。
* 结论：这两项**不满足**"零抗性"判据，不做消除；如要压缩它们的体积，方向是把初值
  打包成运行期解码的数据块，而不是删掉机制。

---

## 4. 体积的真实去向（7.34 MB maximum 产物）

| 桶 | 字符（含嵌套） | 节点数 |
| --- | --- | --- |
| statement | 64,528,761 | 49,100 |
| operator-expr | 20,040,399 | 207,988 |
| function-def | 7,012,340 | 42 |
| name | 3,653,701 | 226,245（其中 99.9% 是生成名） |
| const:int | 1,406,376 | 122,281 |
| container-literal | 464,898 | 2,594 |
| const:str | 278,967 | 79 |

模块级语句 528 条、赋值 46,837 次、函数 42 个、调用 1,016 次。即：**体积几乎全部来自
平坦化/控制流机（表达式与赋值）**，常数混淆只占千分之一量级。想真正瘦身，要动的是
平坦化器的状态/描述符规模，而不是常数机制。

---

## 5. 同轮发现并修复的"产物跑不起来"缺陷：关键字实参改名错位

审计之外的收获来自 photo_stats 的**真机差分**（见 §6）：maximum 产物在 `api` 分支崩了。

```
TypeError: _wwkshkdmxpngka() got an unexpected keyword argument 'cookie'
```

* **根因**：`VariableRenamer` 以**拼写**为键、全模块共用一张改名表，却只改 `def` 的形参、
  不改调用点的**关键字名字**。源码 `photo_info(photo_id, cookie=cookie)` 里，`cookie`
  这个形参被改成了 `_qnysiswamtivjpvgf`，调用点还写着 `cookie=`。
* **修复**（`pyobfuscator/transforms/structure/rename.py`）：
  * `_freeze_call_spellings()`：收集全模块关键字实参名与形参拼写，**交集整份模块冻结**
    （`_should_skip` 命中即不改名）——改一半比不改更危险；
  * 出现 `f(**kwargs)` / `f(**{...})` 时（关键字名字看不见）**所有形参拼写冻结**；
  * 新增 `visit_Lambda`：lambda 形参以前完全不改名，而函数体里的同名读取会跟着全局拼写表
    改，属于同一类"改一半"缺陷。
* **代价**（`probe_freeze_cost.py`，`examples/photo_stats.py`）：冻结 1 个拼写 `cookie`
  （7 次出现 = 名字类 token 的 1.3%），仍有 64 处改名——修复几乎不动混淆强度。
* **回归覆盖**：`<PROJECT_ROOT>\test_pipeline_evidence.py` 新增 3 个用例
  （`keyword_arguments`、`keyword_spread`、`lambda_bindings`），其中 `keyword_arguments`
  同时进 maximum 档；`gate.py` 的两个解释器都会跑。

---

## 6. 差分门禁结果（当轮实测，全部通过）

| 门禁 | 结果 |
| --- | --- |
| `gate.py 313`（34 套，含 `test_pipeline_evidence.py` 8 用例 × 2 seed + 2 个 maximum） | **GATE PASS (313)** —— 含 `pipeline evidence PASS 0 problems`、`abi conformance PASS CONFORMANT` |
| `gate.py 39`（CPython 3.9.25，同一套件） | **GATE PASS (39)** —— 同上（`except*` 按版本跳过） |
| `examples/photo_stats.py` maximum 产物 vs 原生（网络桩差分，3 种调用模式 × 2 个解释器） | **6/6 逐字节一致** |

`photo_harness.py` 把 `urllib.request.urlopen` 换成固定应答（mweb 页面 / POST 接口 / 短链），
原生与产物各跑一遍，比 stdout 的 SHA256 与退出码。它抓到的正是 §5 那个缺陷：
**改前 `api` 模式 rc=1、哈希不一致；改后三种模式全部一致**。终验结果：

| 用例 | 原生 SHA256(前 12) | 产物 SHA256(前 12) | stdout 字节 | 一致 |
| --- | --- | --- | --- | --- |
| 3.13 / mweb | 47EC7DF4A3E9 | 47EC7DF4A3E9 | 157 | ✔ |
| 3.9 / mweb | 47EC7DF4A3E9 | 47EC7DF4A3E9 | 157 | ✔ |
| 3.13 / api | 9409BA28D72E | 9409BA28D72E | 133 | ✔ |
| 3.9 / api | 9409BA28D72E | 9409BA28D72E | 133 | ✔ |
| 3.13 / shortlink | 33709535AF90 | 33709535AF90 | 234 | ✔ |
| 3.9 / shortlink | 33709535AF90 | 33709535AF90 | 234 | ✔ |

产物：`photo_final.py`（3.13，19,755,169 字符）、`photo_final39.py`（3.9，19,560,334 字符），
构建命令 `obfuscator.py examples/photo_stats.py --profile maximum -s 1`；脚本
`<PROJECT_ROOT>\photo_final_check.ps1`。

---

## 7. 遗留建议

1. 整数编码内层算术（3,676 字符 / 0.05%）仍可被一条常量传播折叠。若接受"常数可以字面量
   形式出现"，可再省这 0.05%；若看重"grep 不到常数"，就保持现状。两者不可兼得，
   除非把常数改成运行期解码（会**增加**体积与运行开销）。
2. 想真正给产物瘦身，目标应是平坦化器（§4）：42 个函数里塞了 46,837 次赋值和
   207,988 个表达式节点。
3. DataflowShield 的 `carrier = v ^ m; target = carrier ^ m` 与锚点异或同型（可代数消去）。
   本轮两份产物里它 0 站点（小模块被 profile 跳过）；在真实大工程上若生效，应按同样口径
   重新审计。

---

## 8. 更新记录

* 锚点异或在真实工程产物上的体积账：`examples/photo_stats.py`（maximum, seed 1）
  改前 `photo_rebuild4.py` 19,808,060 字节 / **301 个锚点站点**，
  改后 `photo_final.py` 19,755,169 字节 / **0 个锚点站点** →
  **省 52,891 字节（0.27%）**，且三种调用模式与原生逐字节一致（§6 表）。
* 门禁：`GATE PASS (313)`、`GATE PASS (39)` 均在本次改动后重跑通过。
* 探针与产物都在 `<PROJECT_ROOT>`；`_gate313_run6.out` / `_gate39_run3.out` 是原始门禁输出。
