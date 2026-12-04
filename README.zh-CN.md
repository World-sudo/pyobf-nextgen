# PyObfuscator

[English](README.md) | 中文

PyObfuscator 是一个离线 Python 源码转换与项目封装工具。它将 Python 源码
构建为可执行的 `output.py` 发布物，并组合使用保守的 AST 变换、认证容器和
可选的目标专属 native reader。

主入口是 [`obfuscator.py`](obfuscator.py)。普通源码和 ZIP 路径只依赖 Python
标准库；native 发布路径需要本机具备匹配的工具链。

> **安全边界：** PyObfuscator 的目标是提高静态恢复、批量提取、简单源码 patch
> 和常见 Python hook 的成本。攻击者若完全控制本地解释器、进程和机器，仍可在
> 实际执行时观察代码语义和值。本项目不能让离线客户端中的代码或数据绝对保密；
> 不应在离线客户端内硬编码凭据或长期秘密。

## 功能

- `adaptive` 和 `maximum` 两档 profile，分别面向实际可用的默认强度和更高密度输出。
- 确定性的 AST 保护：私有命名、整数与常量改写、String Vault、数据流材料、
  安全范围内的控制流扁平化、runtime capability 间接化和主模块 guard 改写。
- 保守的语义策略：无法安全处理的结构会跳过对应变换，而不会生成错误的 fallback。
- `--seal-bind` 默认开启源码完整性绑定；其材料会进入 Vault、控制流、capability
  与打包路径，而不只是依赖某一条 `raise`。
- 本地秘密审计，以及将严格符合条件的密码比较降为 `scrypt` verifier 的可选流程。
- 认证的可执行 ZIP 项目包，支持静态本地 import 闭包、显式模块/资源和嵌套的
  ZIP/Marshal 层序。
- 可选的 Native Sector Reader：Windows abi3 `.pyd` 和 Android arm64 `.so`
  发布路径；Android Maximum 还支持 native gate、选择性 AOT/Cython 函数 payload
  与认证 Sector record 组成的混合路径。
- Native Function IR：对严格受限的顶层带类型表达式函数，native 发布物只让 Python
  编译 facade，原函数体则在 C 中完成认证、解密、验证和执行。
- `--seed` 与 `--variant-id` 支持可复现的构建变体；它们会确定性改变结构，但本身
  不是安全边界。

## 能做什么，不能做什么

### 可以做

- 使用保守且确定性的 AST 保护 pass，将单一 Python 入口构建为可执行的
  `output.py`。
- 在不依赖第三方 Python 运行时包的前提下，构建面向 Python 3.9+ 的可移植源码和
  ZIP 发布物。
- 将静态可发现的本地 import 闭包、显式指定的本地模块和声明的资源封装为经过认证的
  可执行 ZIP 发布物，并可选用 ZIP/Marshal 分层 handoff。
- 通过被保护与打包路径实际消费的完整性材料检测源码/容器变更。开启
  `--seal-bind` 后，单独删除一条可见失败分支并不应恢复可正常运行的发布物。
- 审计高概率的本地硬编码 password/key 流程；对于严格受支持的比较形态，可将明文
  password 比较改写为 `scrypt` verifier。
- 在本机具备 Windows 或 Android 所需工具链时构建目标专属的 native-reader 发布物。
  Android Maximum 混合发布会在契约可证明时使用经 O-MVLL 处理的 AOT/Cython 候选；
  无法安全下沉的语义继续保留在受保护 Python 中。
- 将严格符合条件的带类型函数降低为 native-only Sector 记录，使其原始函数体不经过
  Python `compile()`、`exec()`、`eval()`、`marshal.loads()`、pickle 或重建的
  Python bytecode。

### 明确不做

- 本项目不提供绝对机密性、设备绑定、许可证、联网授权或可信执行环境。Android
  Maximum 的 native `strict` guard 会有限检测 tracing、preload/注入和运行时映像
  异常，`audit` 仅用于非 release 诊断。该 guard 只能增加分析成本；攻击者若控制本地
  进程，仍可观察或 patch 执行时的参数、结果、内存、native 调用和控制流。
- 本项目不能安全变换所有 Python 结构。动态 import、反射、frame 或 `__code__`
  检查、复杂作用域、generator、coroutine 与高级元编程可能被原样保留或跳过；请审阅
  构建日志，并对发布物运行项目测试。
- 本项目不会自动发现所有动态模块或资源。打包前需要使用 `--include-module` 与
  `--include-resource` 显式加入这些依赖。
- 本项目不会让 Marshal capsule 跨版本可移植：`-m` 有意要求构建端与运行端使用相同
  的 CPython major/minor。
- 本项目不会下载、猜测或替换 native 工具链。请求目标所需的编译器、headers、ABI
  信息或目标库缺失时，native 构建会失败。Android/Pydroid 的运行时验证必须在真实
  目标设备完成。
- 本项目不能保护最终必须交给离线客户端的秘密。不得将混淆过的 password、私钥、
  token 或最终要返回的明文值当作安全存储。

## 环境要求

| 构建路径 | 要求 |
| --- | --- |
| 普通源码和 ZIP 输出 | Python 3.9+；不需要第三方 Python 包 |
| Marshal capsule (`-m`) | 构建端与目标端使用相同 CPython major/minor |
| Windows native 发布 | Windows x64、MSVC、Python headers 与 `python3.lib` |
| Android native 发布 | Android NDK arm64 API 24+ 编译器和固定 O-MVLL manifest；Maximum hybrid 还需要固定 CPython ABI SDK 与 Cython manifest；必须在目标 Pydroid 验证 |

普通源码和 ZIP 路径面向 Python 3.9+。Marshal 故意与 CPython 小版本绑定，
不保证跨小版本兼容。

## 快速开始

```powershell
# 可移植输出
python obfuscator.py demo\demo.py -o artifacts\demo_obf.py `
  -s 42 --profile adaptive
python artifacts\demo_obf.py

# 保护密度更高的可移植输出
python obfuscator.py demo\demo.py -o artifacts\demo_maximum.py `
  -s 42 --profile maximum
```

`adaptive` 是默认档。离线或冷路径发布能够接受更大体积和更长转换时间时，使用
`maximum`。

## 构建模式

### 普通可移植源码输出

```powershell
python obfuscator.py input.py -o output.py -s 42 --profile adaptive
python obfuscator.py input.py -o output.py -s 42 --profile maximum
```

这是默认的 `input.py -> output.py` 路径。它使用 source-token 完整性绑定，
适用于 Python 3.9+ 运行时。

### 版本绑定的 Marshal capsule

```powershell
python obfuscator.py input.py -o output.py -s 42 --profile maximum -m
```

生成的 capsule 会在 `marshal.loads()` 前检查 CPython 版本。只应在构建端和
发布运行时有意保持相同 CPython major/minor 时使用。

### 认证 ZIP 项目封装

```powershell
# 封装入口模块和静态可解析的本地 import 闭包。
python obfuscator.py app\main.py -o artifacts\app_release.py `
  -s 42 --profile maximum -z

# 若动态导入或资源无法被静态发现，显式补充它们。
python obfuscator.py app\main.py -o artifacts\app_release.py `
  -s 42 --profile maximum -z `
  --source-root app --include-module app.plugins.extra `
  --include-resource assets\defaults.json

# 层序从最外层到最内层指定。
python obfuscator.py input.py -o output.py -s 42 --profile maximum `
  --layers zip,marshal,zip
```

ZIP 层是包含认证 handoff 材料的可执行容器。Marshal 层仍保留同 CPython 小版本限制。

### Native Sector Reader 发布

```powershell
# Windows x64 CPython abi3 发布
python obfuscator.py demo\demo.py -o artifacts\demo_native_win.py `
  -s 42 --profile maximum -z `
  --native-target win-x64-abi3 `
  --native-backend internal `
  --variant-id release-42

# Android arm64 API 24 Maximum hybrid 发布
python obfuscator.py demo\demo.py -o artifacts\demo_native_android.py `
  -s 42 --profile maximum -z `
  --native-target android-arm64-api24 `
  --native-obfuscation-backend omvll `
  --omvll-toolchain C:\toolchains\omvll-android.json `
  --android-python-abi cp39 `
  --android-python-sdk C:\toolchains\android-cpython-cp39.json `
  --cython-toolchain C:\toolchains\cython.json `
  --native-analysis-guard strict `
  --native-aot-report artifacts\android_aot.json `
  --native-cython-report artifacts\android_cython.json `
  --native-publication-report artifacts\android_publication.json `
  --native-size-report artifacts\android_size.json `
  --variant-id release-42
```

Native release 要求 ZIP 为最外层。生成的单文件发布物携带目标专属的 Stage-0
reader 与 Main Reader，并按需认证和暴露项目记录。请求 native target 时，如果
工具链或目标 ABI 不满足，构建会失败，而不是静默退回 Python reader。

Android Maximum hybrid 命令比普通 native-reader 路径更严格：必须固定 O-MVLL、
CPython ABI SDK 与 Cython manifest。交付物仍然只有一个 `output.py`，不会分发相邻
`.so` 文件。运行时 bootstrap 只写出并加载 clear Stage-0 gate；gate 会认证、解密、
解压、复验并按需装载 Sector、AOT 和 Cython image。Android `ctypes` 需要临时私有
`.so` 文件才能加载 ELF；这些文件由 gate 清理，不是额外的发布产物。

可选 LLVM backend 使用固定工具链清单；清单不匹配时会失败：

```powershell
python obfuscator.py input.py -o output.py -s 42 --profile maximum -z `
  --native-target win-x64-abi3 `
  --native-backend llvm --llvm-toolchain C:\toolchains\llvm.json
```

原生构建边界和容器格式说明见 [native/README.md](native/README.md) 与
[native/SECTOR_GRAPH_V4.md](native/SECTOR_GRAPH_V4.md)。V4 文档描述当前的
Prefix V5/SGR4 hybrid 路径；V3 仅作为旧 native-reader fixture 的兼容参考。

## 常用参数

| 参数 | 作用 |
| --- | --- |
| `-s`, `--seed` | 确定性变换 seed |
| `--variant-id VALUE` | 确定性构建变体标签 |
| `--profile adaptive\|maximum` | 选择保护密度 |
| `--seal-bind` / `--no-seal-bind` | 开启或关闭源码/code 绑定；默认开启 |
| `--capability NAME` | 请求对额外的直接 builtin 调用做安全间接化 |
| `--fail-on-local-secret` | 拒绝存在高置信度硬编码 password/key 流程的构建 |
| `--lower-local-secrets` | 将严格符合条件的密码比较降为 verifier-only 形式 |
| `-z` / `-m` / `--layers` | ZIP 项目包、Marshal capsule 或显式层序 |
| `--source-root`, `--include-module`, `--include-resource` | 控制封装构建的项目发现 |
| `--native-target` | 构建 Windows 或 Android native-reader 发布物 |
| `--native-obfuscation-backend omvll`, `--omvll-toolchain` | 要求固定 Android O-MVLL backend 与 manifest |
| `--android-python-abi`, `--android-python-sdk`, `--cython-toolchain` | 为 Android hybrid 输出选择固定的 CPython ABI 与 Cython 工具链 |
| `--native-analysis-guard strict\|audit` | Android gate guard；`audit` 仅用于非 release 诊断 |
| `--native-aot-report`, `--native-cython-report` | 输出 Android Maximum 的候选、变换与 ABI 报告 |
| `--native-publication-report`, `--native-size-report` | 输出 Android Maximum 的最终函数路由与体积/审计报告 |

完整且实时的命令行说明请运行：

```powershell
python obfuscator.py --help
```

## 验证

```powershell
python -m unittest discover -s test -v

# 聚焦打包和 native reader 的检查
python test\test_packaging.py
python test\test_native_sector.py
```

生成产物应放在 `artifacts/` 或 `demo/outputs/`。它们已被 Git 忽略，不应提交。

## 仓库结构

```text
obfuscator.py          CLI 入口
pyobfuscator/
  core/                配置、pipeline 调度、秘密审计
  transforms/          control-flow、data、runtime、security、structure 分组 pass
  packaging/           项目组装、ZIP 层、native Sector 集成
  utils/               日志与确定性命名工具
native/                C 源码、目标 adapter、vendor crypto 输入
demo/                  标准源码 demo 和打包 fixture
test/                  维护中的回归和 smoke 测试
artifacts/             Git 忽略的生成输出目录
backup/snapshots/      本地改动前快照和 checksum
```

历史扁平 Python import 路径仍是兼容 shim，因此
`pyobfuscator.pipeline`、`pyobfuscator.transforms.flatten` 等旧导入仍可工作。
新的内部代码使用分组后的 package 路径。

## 实现原理与源码导读

本节是对当前实现的工程说明，不是“混淆后不可逆”的宣传。PyObfuscator 的
核心做法是把多个真实参与语义的变换、运行时状态、认证材料和封装层组合起来，
提高静态阅读、批量字符串恢复、控制流模板匹配和一次性整包 dump 的成本。它不能
改变 Python 在本地执行时的基本事实：某个值即将被比较、打印、调用或返回时，拥有
解释器控制权的攻击者仍可能观察它。

源码导读中的路径均相对于仓库根目录。最主要的入口是 `obfuscator.py`、
`pyobfuscator/core/pipeline.py`、`pyobfuscator/packaging/project.py`、
`pyobfuscator/packaging/zip_container.py` 和
`pyobfuscator/packaging/native_sector.py`。

### 1. 总体流水线

构建不是“把源码压成一个文件”这么简单，而是先在 AST 层建立可验证的变换结果，
再按输出模式选择源码、Marshal、ZIP 项目包或 native reader。项目封装和单文件源码
输出共享前半段变换，但项目封装会额外处理 import 闭包、资源和模块边界。

```mermaid
flowchart TD
    A["input.py"] --> B["ast.parse"]
    B --> C["作用域、反射和语义扫描"]
    C --> D["内置函数与 import 间接化"]
    D --> E["名称、整数、常量池变换"]
    E --> F["Dataflow Shield"]
    F --> G["String Vault"]
    G --> H["控制流平坦化 CFF"]
    H --> I["完整性绑定与 AST compile 验证"]
    I --> J["ProtectedModuleArtifact"]
    J --> K{"包装模式"}
    K --> L["普通 output.py"]
    K --> M["Marshal capsule"]
    K --> N["ZIP facade / Raw Ledger"]
    N --> O{"native target"}
    O --> P["Python reader"]
    O --> Q["Windows .pyd"]
    O --> R["Android .so"]
```

`pipeline.py` 中的 `_apply()` 是所有 AST pass 的共同调度边界。每个 pass 会记录
开始时间，开启 heartbeat，访问 AST，执行 `ast.fix_missing_locations()`，用
`compile()` 对结果做语法和基本语义合法性验证，再记录节点数量和耗时。变换超出
配置预算、触发不安全结构或无法通过验证时，项目构建可以回退到较低侵入的表示；
不会为了“看起来更复杂”而强行改写无法证明安全的 Python 结构。

### 2. AST、作用域与变换安全

#### 功能是什么

所有主要源码变换都以 Python AST 为输入和输出。AST 保留语句、表达式、函数、类、
异常区域和作用域关系，使变换可以在语法结构上工作，而不是用正则表达式替换源码。

#### 为什么存在

字符串替换无法可靠区分局部变量、属性名、字符串内容、导入别名和反射元数据；
AST 也不能自动解决全部 Python 动态语义，但能提供明确的作用域边界、节点类型和
位置，从而把“可改写”和“应该保留”的结构分开。

#### 输入与内部步骤

1. `ast.parse()` 把输入文本解析为树。
2. 预扫描识别作用域声明、动态 import、反射调用、generator、async、资源访问和
   本地秘密模式。
3. 各个 `NodeTransformer` 按配置顺序访问树。
4. 每个变换结束后修复缺失位置并调用 `compile()` 验证。
5. 项目封装会把每个模块分别处理，再把结果包装为 `ProtectedModuleArtifact`。

#### 输出与回退

输出仍是可以被目标 Python 解释器执行的 AST 生成源码，或供后续包装的模块载荷。
无法证明安全的函数或模块保留原结构、降低变换密度，或者在项目模式下记录明确的
回退原因。这里的“回退”是语义保护措施，不是静默吞掉错误。

#### 能提高什么成本、不能防什么

它提高了基于源码格式和固定 AST 模板的批量恢复成本，但不能阻止对方在
`compile()`、`exec()` 或最终函数边界抓取当前正在执行的语义。

#### 对应源码入口

`pyobfuscator/core/pipeline.py`、`pyobfuscator/core/config.py`，以及
`pyobfuscator/transforms/` 下的分组 pass。

### 3. 名称重命名：只改安全的绑定关系

#### 功能是什么

`VariableRenamer` 为局部且非公开的标识符生成确定性随机名称，并同步修改定义点和
引用点。生成名称遵循 Python 标识符规则，并避开运行时 helper、保留名称、公开接口
和跨模块边界名称。

#### 内部步骤

```text
进入函数/类/模块作用域
 -> 收集赋值、参数、导入别名和引用
 -> 读取 global/nonlocal 与保留名集合
 -> 排除公开反射和项目接口
 -> 建立 old_name -> new_name 映射
 -> 只在同一安全作用域内改写 def/use
 -> 离开作用域并恢复父作用域映射
```

属性访问中的 `obj.name`、字符串形式的 API 名称和可能被反射读取的公开名称不会
被当作普通局部变量处理。项目封装还会保留模块之间需要稳定解析的 import 接口。
这就是为什么名称混淆不是简单的全局 `replace()`。

#### 什么时候跳过

遇到 `global`、`nonlocal`、闭包捕获、动态 `globals()`/`locals()`、公开模块接口、
可能被反射读取的名称时，会缩小改写范围或保留名称。错误重命名比少改一个名称更
容易破坏 Python 语义，所以该 pass 的安全边界是保守的。

#### 对应源码入口

`pyobfuscator/transforms/structure/rename.py` 的 `VariableRenamer`。

### 4. Builtin 与 import 间接化

#### BuiltinObfuscator

该 pass 对部分直接、未被局部或全局变量 shadow 的 builtin 调用做安全间接化，当前
常见目标包括 `print`、`input`、`open`，也可以通过 `--capability NAME` 请求额外的
直接 builtin。运行时调用经过随机命名的 capability/间接引用，并把调用上下文纳入
真实的 ticket、witness 或绑定计算。

它不会把所有名字都机械替换：`globals()`、`locals()`、`vars()` 等作用域敏感函数，
被用户重新定义的 builtin，以及可能依赖反射结构的调用会保留。这个 pass 的价值是
减少静态调用点的直接标签，不是隐藏 Python 本身的 builtin 表。

#### ImportDynamicer

普通单文件模式可以把部分 import 操作改成间接加载，降低静态 import 文本的直接
可读性。项目 ZIP 模式需要构建 import 闭包，因此 `project.py` 在生成项目载荷时会
保留必要的跨模块 import 语义，并为模块 finder 建立自己的 route 查询。

动态 import 无法仅靠静态 AST 完整发现。代码使用运行时拼接的模块名、
`importlib.import_module()` 或等价机制时，构建器会要求显式传入重复的
`--include-module dotted.name`；否则会在构建期拒绝，而不是生成一个缺少依赖的
发布物。资源也可以用 `--include-resource PATH` 显式纳入。

#### 对应源码入口

`pyobfuscator/transforms/runtime/builtins.py`、
`pyobfuscator/transforms/runtime/imports.py`，项目发现逻辑在
`pyobfuscator/packaging/project.py` 的 `resolve_project()`。

### 5. 整数常量与 Constant Pool

#### 整数表达式变换

`IntegerObfuscator` 将部分整数常量改写成运行时等价表达式。实现包含 bit-slice、
split-sum、affine word、bitwise、modular、factored 和 chain 等表达式族，并可能在
不同 pipeline 阶段重复调用。每个表达式必须在目标 Python 版本上保留相同整数值、
溢出行为和布尔上下文；它不是密码学加密。

例如一个常量可以被表示成带掩码的加法、位移、异或和模运算组合，生成后仍在运行时
还原为同一个整数。它主要对抗字符串/整数常量扫描和固定表达式模板，不适合保护真正
需要保密的密钥。

#### ConstantPoolBuilder

常量池 pass 收集适合池化的整数，按确定性 seed 编码到 pool/chunk 中，再把原位置
替换成按索引读取的表达式。池中的字段必须被真实引用；构建器不会把大量无引用表项
当成保护主体。涉及反射、特殊常量身份或容易改变求值顺序的位置会跳过。

#### 对应源码入口

`pyobfuscator/transforms/data/literals.py`、
`pyobfuscator/transforms/data/constant_pool.py`。

### 6. 本地秘密审计与 verifier lowering

#### 审计

`LocalSecretVerifierLowering` 首先扫描高置信度的本地 password/key 流程，例如输入值
与静态口令比较，随后在日志中提示风险。`--fail-on-local-secret` 可将此类发现变成
构建失败；`--no-secret-audit` 只关闭审计提示，不会把本地秘密变成安全秘密。

#### 严格降级

启用 `--lower-local-secrets` 时，仅对可以证明输入来源、比较关系、成功分支和静态
响应唯一绑定的形态进行 lowering。比较值改为带 salt 的 `scrypt` verifier，成功分支
的静态响应也进入受保护表示。多密码、shadowed `input`、动态反射、不唯一绑定或
复杂副作用结构会跳过。

```mermaid
flowchart LR
    A["输入表达式"] --> B["识别 password/key 比较"]
    B --> C{"是否唯一且可证明"}
    C -->|"否"| D["保留原结构并记录原因"]
    C -->|"是"| E["salt + scrypt verifier"]
    E --> F["保护 accepted branch 响应"]
    F --> G["运行时比较并继续原副作用"]
```

这会减少“直接搜索口令字符串”的收益，但不能保护必须在离线客户端最终显示的 key，
也不能防止攻击者 patch 成功分支或在 native/Python 调用边界观察输入输出。真正需要
撤销、授权或不可导出的秘密时，应使用仓库外的可信服务或硬件边界；那不属于本项目。

#### 对应源码入口

`pyobfuscator/transforms/security/secret_verifier.py`。

### 7. Dataflow Shield：让中间状态成为真实依赖

#### 功能是什么

Dataflow Shield 识别可证明为整数的数据流，为函数或赋值区域生成 carrier、mask 和
witness。witness 在真实赋值路径中随状态更新，并被 String Vault、CFF、capability
或 module seal 继续消费。

#### 为什么不是“随机变量垃圾”

如果删除一个变量不会改变任何后续结果，它只是体积噪声。这里的 witness 会参与后续
路由、解码或绑定计算，因此其值改变会导致后续 key、tag、descriptor 或状态转移不再
匹配。它的目标是提高局部 patch 和单点恢复成本，而不是制造不可达代码。

```mermaid
flowchart TD
    A["真实整数赋值"] --> B["carrier / mask 更新"]
    B --> C["局部 witness"]
    C --> D["Vault decoder"]
    C --> E["CFF edge decode"]
    C --> F["capability ticket"]
    C --> G["module seal/drift"]
```

#### 什么时候跳过

无法证明为整数的数据流、作用域动态变化、反射访问或会改变副作用顺序的区域会降低
覆盖率或跳过。日志中的覆盖统计用于区分“真实保护”与“没有适用变换”。

#### 对应源码入口

`pyobfuscator/transforms/data/dataflow_shield.py`。

### 8. String Vault：分片、上下文和 epoch 更新

#### 功能是什么

String Vault 访问 `str`/`bytes` 常量时建立 `_StringEntry`，将条目分配到多个 shard、
lane 和 dialect，并把原字面量替换为带 ticket、context、witness 的 decoder 调用。
运行时只在使用点附近恢复需要的明文。

```mermaid
flowchart LR
    A["str / bytes 常量"] --> B["entry 收集与 shard 分配"]
    B --> C["lane payload + epoch"]
    C --> D["header / codebook / descriptor"]
    D --> E["ticket + context + witness"]
    E --> F["运行时 decoder"]
    F --> G["使用点得到明文"]
    G --> H["next epoch 重写 payload"]
    H --> F
```

#### 内部步骤

1. `visit_Constant()` 收集字符串和 bytes，并为每个条目记录原位置与使用上下文。
2. `_partition_entries()` 按 profile 将条目分成多个非空 shard。
3. `_shard_dialect()` 为 shard 选择 lane 顺序、字段顺序和 lane style。
4. payload 会按 lane 存储；header、codebook、descriptor epoch 和 ticket 用于选择
   正确的读取路径。
5. decoder 根据 ticket/witness/context 派生当前 key，读取 payload epoch，还原明文，
   计算 next epoch 并写回存储。

因此 Vault 不是一个统一的 `decode(index)` 字典，也不是简单的单次 XOR。不同调用点
继续携带自己的上下文。不过，运行时真正需要的字符串仍可能被调试器、I/O hook、
内存扫描或业务输出观察。

#### 什么时候跳过

特殊常量身份、反射敏感结构、无法安全替换的 AST 上下文或会改变求值顺序的位置会
保留原常量。构建日志应显示收集数、shard 数、dialect 和跳过原因。

#### 对应源码入口

`pyobfuscator/transforms/data/string_vault.py` 的 `StringObfuscator`。

### 9. 控制流平坦化：从 AST 到真实状态机

这是本项目最容易被误解的模块。CFF 不是把函数变成一堆随机 `if`，也不是完整 Python
VM。它只对能够证明安全的同步函数做 AST 级控制流重写：原语句仍然被执行，只是原来
由 Python 语法直接表达的后继关系被搬到一个带 descriptor 的 dispatcher 中。

#### 9.1 函数适配检查

`visit_FunctionDef()` 和 `visit_AsyncFunctionDef()` 是入口。函数在进入重写前会检查：

- 是否已标记为 atomic capability 或 atomic Vault transaction；
- 是否包含 `yield`、`yield from`、generator 语义；
- 是否使用 `locals`、`vars`、`dir`、`eval`、`exec`、`compile`、`currentframe` 或
  `_getframe` 等动态 introspection；
- 是否已经被 flatten；
- CFG block 数是否超过 profile 的真实预算；
- 是否存在可用 relay；
- 生成 AST 是否能通过目标 Python 的 `compile()` 验证。

检查失败时函数被跳过或回退到其他已验证 pass。这样做是为了保留 Python 的
`try/finally`、closure、frame 和副作用顺序，而不是为了追求 100% 覆盖率。

#### 9.2 作用域、docstring 和声明

`_flatten_function()` 先深拷贝函数体，保留第一条 docstring，并用
`_ScopeDeclarationHoister` 提取 `global` 与 `nonlocal` 声明。生成 dispatcher 后，
docstring、作用域声明和新状态程序按正确顺序放回函数体。局部变量仍然是 Python 局部
变量，闭包 cell 和公开反射边界不能被这个步骤随意重建。

#### 9.3 反向编译语句序列

`_compile_sequence()` 从函数体末尾向前处理语句，因为当前语句需要知道“正常执行后
应该去哪个状态”。每个语句由 `_compile_statement()` 转换成内部 block：

| 内部 block | 真实含义 |
| --- | --- |
| `linear` | 执行一段原语句后转到唯一后继 |
| `branch` | 计算原条件并在 true/false 后继之间选择 |
| `jump` | 处理 `break`、`continue` 或显式跳转 |
| `terminal` | 保留 `return` 或 `raise` 的真实终止语义 |
| `for_init` / `for_head` | 保存迭代器建立、取值和耗尽分支 |
| `relay` | 真实更新状态材料后转发到后继 |
| `exit` | 函数正常结束的终止状态 |

`if` 的两个分支、`while` 的回边、`for...else` 的耗尽路径、`break`/`continue` 的
目标都在此阶段建立。原 AST 语句不会变成字符串再执行，也不会使用 `eval()` 重建。

#### 9.4 状态 ID 和可达图

先建立 exit state，再反向编译语句并得到 entry state；随后加入 exit block，删除不
可达 block，扩展 relay/alias，并为每个状态计算 case material。状态 ID 是随机生成的
大整数而非连续编号，因此静态分析不能只凭 `0, 1, 2` 猜测顺序；但每一个可达状态都
必须对应真实语句、分支、循环或状态更新。

#### 9.5 Edge descriptor 如何编码后继

每条边都会安装 descriptor。逻辑字段包括：

```text
payload + mask + context + turn + witness
```

目标状态不直接存为明文常量。构建时会先得到候选目标与 source 的关系，再结合 module
seal 和 dataflow witness 编码，例如：

```python
encoded_target = candidate ^ source
if module_seal_enabled:
    encoded_target ^= module_seal_secret
if dataflow_witness_enabled:
    encoded_target ^= initial_dataflow_witness
payload = ((encoded_target + mask) & word_mask) ^ context
```

运行时使用当前 source、seal、witness、payload、mask 和 context 逆向恢复目标，然后
更新 material、epoch、route 或 descriptor 状态。删掉某个认证或 drift 输入，不只是
少一次检查，而会让后继状态或后续解码不匹配。

#### 9.6 descriptor store 方言

`_install_edge_descriptors()` 根据 profile 和 seed 选择真实存储布局：

| 方言 | 运行时布局 |
| --- | --- |
| `parallel` | payload、mask、context 分开存储并按 slot 读取 |
| `record-permuted` | 一个记录内的字段顺序打乱，解析顺序由 descriptor 指示 |
| `ring-record` | 逻辑 slot 映射到 ring 的物理 slot，访问时更新 ring 状态 |
| `xor-record` | maximum 可将记录字段拆成 share，读取时真实 XOR 合并 |

这些字段必须同时参与读取、解码、重写或 witness 计算。它们不是“填充表”；删除
一个有效字段应导致认证或状态链失败。

#### 9.7 dispatcher 方言

Python 3.9 没有通用的 `switch` 语句，所以 dispatcher 由多层 `while` 和条件链组成。
`_build_dispatcher()` 会按方言生成：

- `bucket-chain`：先按 bucket 定位，再在 bucket 内比较 case；
- `bucket-tree`：用二叉条件树缩小候选范围；
- `bucket-fanout`：多路 fan-out 后再进入局部 case chain；
- `bucket-rotated`：maximum 中对 tag/bucket 做旋转后路由。

抽象运行过程如下：

```mermaid
flowchart TD
    A["原始函数 AST"] --> B["安全特征扫描"]
    B --> C["反向编译语句序列"]
    C --> D["linear / branch / loop / terminal block"]
    D --> E["随机大整数 state ID"]
    E --> F["可达图清理与 relay 扩展"]
    F --> G["edge descriptor + witness"]
    G --> H["bucket-chain/tree/fanout/rotated dispatcher"]
    H --> I["while state != exit"]
    I --> J["解码后继并执行当前 block"]
    J --> H
```

dispatcher 不是“失败路径状态机”：业务语句、正常分支、异常终止、循环回边和函数
返回都必须从图中走过。对于不支持安全 lowering 的结构，CFF 会记录跳过原因。

#### 对应源码入口

`pyobfuscator/transforms/control_flow/flatten.py` 的
`ControlFlowFlattener`、`_compile_sequence()`、`_compile_statement()`、
`_expand_state_graph()`、`_install_edge_descriptors()` 和 `_build_dispatcher()`。

### 10. Opaque Predicate Engine

`OpaquePredicateEngine` 生成基于真实变量、witness 或可证明恒等关系的条件表达式，
用于让部分边选择不呈现为直接常量。它必须保持原分支的结果和副作用顺序，因此不是
“万能不可化简谓词”。如果条件材料不可靠，或加入谓词会改变异常/短路行为，就不应
使用它。对应源码入口是 `pyobfuscator/transforms/control_flow/opaque.py`。

### 11. Integrity：源码绑定不是秘密保护

启用 `--seal-bind` 时，完整性 pass 会为输出建立 source-token/normalized-code
fingerprint。运行时读取自身代码，按约定规范化 token 后使用 BLAKE2s 计算摘要，并
将 seal、mask、多个 drift anchor 和派生的局部状态放进真实保护路径。

```mermaid
flowchart TD
    A["自身源代码 token"] --> E["BLAKE2s fingerprint"]
    B["ZIP/Raw anchor commitment"] --> F["joint root"]
    C["handoff witness"] --> F
    D["native reader witness"] --> F
    E --> G["seal + drift"]
    F --> G
    G --> H["Vault / CFF / capability / route / record key"]
    H --> I["当前模块或当前状态继续执行"]
```

完整性值被消费在 Vault、CFF、capability、project route 或 record key 中，因此删掉
单独的 `raise`、只修改一个 `expected/mask` 或只替换一个 route 不应恢复原执行链。
`--no-seal-bind` 只关闭源码/归档整体 Binder；ZIP/Marshal handoff、descriptor、tag、
Sector commitment 和 record authentication 仍然存在。

它防的是低成本篡改和局部校验绕过，不是防止动态提取。拥有解释器控制权的人仍可在
正常输入路径中观察当前明文、函数结果和 native 调用。

#### 对应源码入口

`pyobfuscator/transforms/security/integrity.py`，以及包装阶段对
`ProtectedModuleArtifact` 和 project seal 的处理。

### 12. 项目图与 ProtectedModuleArtifact

#### 项目发现

项目 ZIP 不是简单地把一个 `.py` 放进压缩文件。`resolve_project()` 从入口推导
source root，解析静态 `import`、`from ... import ...`、相对导入和父包，并将本地
模块、资源和入口组织成 `ProjectGraph`。

```mermaid
flowchart TD
    A["入口文件"] --> B["source root 推导"]
    B --> C["静态 import 闭包"]
    C --> D["模块与父包节点"]
    A --> E["资源路径扫描"]
    E --> F["ResourceSource 节点"]
    D --> G["ProjectGraph"]
    F --> G
    G --> H["每模块 AST 变换"]
    H --> I["ProtectedModuleArtifact"]
```

`ModuleSource` 表示源码模块，`ResourceSource` 表示资源，`ProjectGraph` 表示发现后
的闭包，`ProtectedModuleArtifact` 携带每模块混淆结果、元数据和 seal 上下文，
`PackageBuildResult` 汇总层、记录、分片和诊断统计。

#### 动态 import 为什么会报错

静态闭包无法知道运行时字符串会拼出什么模块名。为了避免 release 中漏掉真实依赖，
构建器会报：

```text
dynamic import ... requires explicit --include-module entries
```

用 `--include-module package.module` 显式加入候选模块后，解析器才会继续构建。资源
则用 `--include-resource PATH` 纳入。这个失败是构建期可诊断错误，不是运行期偷偷
吞掉依赖。

### 13. ZIP：合法启动外壳与普通层

#### 普通 ZIP 层

`-z` 或 `--layers` 中的 `zip` 会把当前 payload 变成可执行 ZIP-app。ZIP 层生成
bootstrap、descriptor、受认证的 archive entries、witness root 和可选 handoff；
最外层仍是 Python 能识别的合法 ZIP，不使用损坏 ZIP、多 EOCD、重叠 entry 或解析器
差异作为主保护手段。

普通层的逻辑可以概括为：

```text
当前 payload
 -> archive entries
 -> descriptor / witness root
 -> tag 与 handoff 验证
 -> bootstrap 恢复下一层
 -> 执行下一层
```

ZIP 中的业务条目名称、descriptor 字段和 witness 由确定性命名辅助生成；名称随机化
本身不是安全边界，真正的约束来自 descriptor、payload、archive digest 和 handoff
共同参与认证。

#### Raw Prefix / Sector Ledger 路径

项目封装可以进一步使用“合法 ZIP facade + 前置 Raw Ledger”。此时 ZIP Central
Directory 主要负责让 Python 找到 bootstrap 和少量 anchor，真实 module/resource
记录由前置私有记录图承载。Bootstrap 不应通过 `ZipFile.infolist()` 扫描所有条目来
定位业务 payload，而是使用 authenticated anchor 与 raw directory route。

```mermaid
flowchart TD
    A["output.py"] --> B["艺术注释前缀"]
    B --> C["Raw Prefix"]
    C --> D["Stage-0 / ledger / record fragments"]
    A --> E["合法 ZIP facade"]
    E --> F["bootstrap + 少量 anchor"]
    F --> G["ZIP anchor root"]
    D --> H["Raw Ledger root"]
    G --> I["joint authentication"]
    H --> I
    I --> J["route-only module/resource lookup"]
    J --> K["当前模块或资源按需解封"]
```

Raw 记录包含真实参与定位或认证的 route、offset/length、predecessor/successor、
epoch、nonce、tag、commitment 和 ratchet 材料。`cursor-chain`、`keyed-bucket`、
`rotating-ring` 和 `split-bank` 是不同的记录图解析方式；它们必须读取并更新真实
记录，不能用删除后不影响执行的假 sector 充数。

Raw Ledger v2 会把受保护内层 ZIP 的每个 member 保存为独立认证 frame。启动时，
facade 只解密 member manifest 与私有 directory，然后校验所有 frame 的 tag、密文
commitment、route、epoch、物理区间和 predecessor/successor 链。这个启动扫描会读取
密文，但不会解密 member payload。验证完成后，它向既有内层 bootstrap 提供一个
authenticated archive view：

```text
ZIP anchors + Raw Ledger
 -> 验证 joint root 与加密 member manifest
 -> 验证全部 ciphertext frame 和完整 record chain
 -> 创建 authenticated archive view
 -> 只解密 __main__.py
 -> 内层 bootstrap 按 member 向 archive view 请求数据
```

facade 不再把 Raw Ledger chunks 拼接成完整 legacy ZIP，不再通过
`ZipFile(BytesIO(...))` 打开这种重建字节串，也不再将它写入
`__PYOBF_ARCHIVE__`。archive view 会保留既有 witness 逻辑所需的 ZIP metadata，只
缓存实际读取过的 member，并在关闭时释放缓存引用。这是 member 级惰性边界；内层
legacy bootstrap 为恢复当前 payload，仍可能请求多个经过认证的 member。

Raw Ledger archive view 还会直接拒绝 `infolist()` 与 `namelist()`。内层 bootstrap
统一通过 `resolve_routes(prefix, key, tokens)` 认证边界发现 witness record、descriptor
bank 与 payload record。view 使用调用方给出的域前缀和 route key 对认证 manifest 中
的名字计算 route，只按 16-byte token 的指定顺序返回命中的 member，不返回任何未命中
成员清单。调用方会再次复算每个返回成员的 name-to-token 映射；缺失、重复、重放、
错序、畸形结果或把 `__main__.py` 冒充为业务 record，都会在读取 member 明文前失败。
普通 `zipfile.ZipFile` 仍在同一个 helper 内保留私有兼容扫描，因此 nested/legacy ZIP
路径继续可执行，但 Raw Ledger view 本身不再提供这类枚举能力。

这消除了 protected archive-view 路径在启动时暴露完整 member inventory 的问题，但
并不等于 legacy 压缩 payload 已经变成 module/function 级存储：当前内层 bootstrap 仍
可能解密重建当前压缩 stage 所需的全部 authenticated payload fragments。真正的项目
module/resource 惰性读取由下文的 route-only project catalog 单独负责。

历史 SGR3 产物另有一层项目级 route catalog。当前 Android hybrid release 使用 SGR4，
但 route-only catalog 的目标相同：`adaptive` 将加密 module/resource 目录分为 2-4 个
非空 shard，`maximum` 分为 4-8 个。启动时只验证全局 graph root 和每个 shard 的密文
commitment，不解密业务名称；`exists()`/`read()` 根据 keyed route 只打开命中的一个 shard。
资源目录遍历确实需要查看路径前缀，因此会逐 shard 打开短生命周期视图，每次继续前擦除
上一份目录明文。对应 module/resource record 仍要到实际读取时才解封。SGR3 继续保持对
历史产物的读取兼容。

#### ZIP 和 Raw Prefix 的联合根

anchor root 与 raw ledger root 会共同参与 project/joint root 的派生，再影响 locator
key、record key、handoff token、native reader 材料和 module seal。只抽出 ZIP 或只抽出
Raw Prefix 都不应独立得到可执行业务链；修改 anchor、偏移、tag、route、fragment 顺序
或 epoch 会在业务输出前破坏认证或状态链。

这提高的是容器枚举、整包解码和单点篡改的成本，不是对动态调试的绝对防护。运行时
首次导入某模块时，当前模块明文仍可能短暂出现在 `compile()` 输入中。

#### 对应源码入口

普通层与 facade/ledger 构建在 `pyobfuscator/packaging/zip_container.py`，项目记录
和 loader 在 `pyobfuscator/packaging/project.py`。Raw Ledger 的主要构建入口包括
`_legacy_archive_members()`、`_raw_archive_manifest()`、`_build_raw_ledger()`、
`_encode_raw_directory()` 和 `_raw_ledger_runtime_source()`。

### 14. 惰性模块与资源读取

#### 模块

项目运行时注册 finder/loader。Python import 系统先提供模块名，finder 再向受认证的
route-only catalog 查询“是否存在”和最小 package 元数据；只有 `exec_module()` 真正
需要当前模块时，loader 才打开该模块 record、验证 descriptor/tag/epoch，解封当前
载荷并调用 `compile()`/执行。

```mermaid
sequenceDiagram
    participant I as "importlib"
    participant F as "project finder"
    participant R as "route-only reader"
    participant L as "record ledger"

    I->>F: "find_spec(name)"
    F->>R: "module_exists(name)"
    R->>L: "keyed route lookup"
    L-->>R: "exists + package flag"
    R-->>F: "minimal metadata"
    I->>F: "exec_module(name)"
    F->>R: "read_module(name)"
    R-->>F: "only current module payload"
    F->>F: "compile and execute current module"
```

模块 record 具有独立 key、descriptor、nonce、epoch 和 record chain。读取后的状态会
按模块独立更新；合法的条件导入、循环导入、重复 import 和 `reload()` 不应因为导入
顺序改变而得到不同的业务语义。

#### 资源

资源 facade 支持项目使用的 `importlib.resources` 路径：`files()`、`iterdir()`、
`joinpath()` 以及文本/二进制读取。资源名称查询和模块查询一样由 route 驱动；调用
`read_text()` 或 `read_bytes()` 时只解封当前资源 record，并执行独立认证和 epoch
更新，不在启动时把所有资源变成明文字典。

#### 能提高什么成本、不能防什么

它缩小了启动期明文范围和一次 `compile()` hook 的覆盖面，能降低“一次 dump 全项目”
的效率。但攻击者可以重复导入每个模块、调用每个资源读取接口，最终逐项观察实际
使用内容；惰性不是秘密消失。

### 15. Marshal capsule 与多层 handoff

`-m` 生成绑定 CPython minor 的 Marshal capsule；它不是跨版本的通用字节码格式。运行
时会先检查 Python 版本，再消费 handoff、验证 descriptor/tag，最后才允许
`marshal.loads()`。版本/平台不匹配属于环境诊断；其他保护失败使用统一的运行时失败
路径，不把内部 traceback 作为 release 输出。

`--layers zip,marshal,zip` 的顺序按“外层到内层”解释。每个相邻层之间预生成独立
boundary token：外层认证成功后向下一层交付 token，下一层只消费一次；token 会参与
descriptor key、record chain、payload 解封和最终 tag。这样层层包装不是简单的线性
“全部剥开后再统一解码”，抽出的内层也不能脱离其 handoff 上下文独立运行。

```mermaid
flowchart LR
    A["外层 ZIP 认证"] --> B["handoff token"]
    B --> C["Marshal 版本检查"]
    C --> D["内层 descriptor/tag"]
    D --> E["下一 handoff"]
    E --> F["项目 root 或最终源码"]
```

非分层的旧 `-m` 行为保持兼容；只有真正存在相邻层时，才启用对应 boundary handoff。

#### 对应源码入口

层序解析、项目构建和 handoff 编排在
`pyobfuscator/packaging/project.py`；ZIP 层的 descriptor/handoff 逻辑在
`pyobfuscator/packaging/zip_container.py`。

### 16. Native Sector Reader：什么会进入 `.pyd`/`.so`

native target 不是把整个 Python 项目自动编译成 C 扩展。Windows 的 `.pyd` 和 Android
的 `.so` 主要承担：

- Stage-0 与 Main Reader 的装载和跨区域 handoff；
- Sector Graph/Raw Ledger 的打开、route 计算和记录选择；
- 启动时验证全部 catalog shard 密文 commitment，但不解密 catalog；
- 查询时只解密命中的 keyed route shard，资源遍历时逐 shard 使用短生命周期视图；
- catalog、descriptor、tag、commitment 和 epoch/ratchet 验证；
- XChaCha20-Poly1305 记录解密和内存清理；
- 受控的 native core 辅助边界和受限 Function IR 执行器。

普通 Python 业务、不能安全 lowering 的函数、第三方模块和大多数 Python 语义仍由
Python 运行时处理。native reader 解封后，项目 loader 才会按需将当前模块交给
`compile()`。因此 `.pyd`/`.so` 是容器和受保护运行时的一部分，不是“所有源码都被
编译后自然安全”。

如果模块包含已降低函数，经过认证的 `PYO_MOD3` 模块 envelope 还会携带私有 bridge
标识符。loader 仅在编译当前模块前，将该标识符绑定到 native reader 的 `execute`
方法。bridge 名会确定性检查并避开用户源码中的已有绑定；它不是按业务函数公开的一组
可辨识 API。

```mermaid
flowchart TD
    A["ZIP bootstrap"] --> B["Stage-0 native adapter"]
    B --> C["跨区域 descriptor / witness"]
    C --> D["Main Reader"]
    D --> E["Sector route + authenticated record"]
    E --> F["按需解封当前模块/资源"]
    F --> G["Python loader compile 当前载荷"]
```

Windows target 是 `win-x64-abi3`，目标为 CPython 3.9+ 可用的有限 ABI；Android target
是 `android-arm64-api24`，由 C ABI `.so` 负责 sector 解封，Pydroid 真机运行仍需在
目标环境单独验收。缺少 MSVC、Python headers、Android NDK、目标 ABI 或固定 LLVM
工具链时，构建必须明确失败，不自动猜测替代环境。

native 后端分为：

- `internal`：仓库内可审计、可复现的 native variant 生成；
- `llvm`：严格 opt-in，必须通过 `--llvm-toolchain` manifest 的绝对路径、SHA-256、
  版本、target flags、pass probe 和 ABI probe；失败时不能静默降级到 internal。

外部 LLVM 后端只允许处理自动生成的 route/parser/handoff helper，不应修改
Monocypher、BLAKE2s、XChaCha20-Poly1305、Python ABI adapter 或 cleanup path。

#### Android Maximum hybrid 发布

当 O-MVLL、Android CPython ABI SDK 与 Cython manifest 都已固定并通过验证时，
Android Maximum 还可以发布认证的混合 native runtime。这是**函数级选择**，不是把任意
Python 都宣称编译成 C：

- 经 Native IR v2 静态证明的函数可以胜出 AOT 候选，并作为专属 native transaction
  运行；
- 已审计、固定入口的 Cython 候选可以在其受限 CPython 合约成立时胜出；
- 动态或不受支持的函数仍保留在受保护的 Python module 中。

每个函数只有一个最终 backend。生成过候选不等于已发布：publication report 明确区分
`eligible`、`compiled`、`validated`、`selected`、`published` 与 `routed`。胜出函数的
Python body 会被很小的认证 facade 替换，因此其原始 body 不会经过 Python `compile()`。
Sector record、不透明 route、module ticket、epoch、ratchet、ABI、image digest 与 backend
manifest digest 会一起绑定。

当前 hybrid 输出使用 Prefix V5 和 SGR4：

```text
output.py
  1  clear 且经过认证的 Stage-0 gate bootstrap
  2  加密的 Main Sector Reader image
  3  加密的 SGR4 Sector graph / raw ledger
  4  加密的 AOT ELF image（存在 AOT winner 时）
  5  加密的 Cython ELF image（存在 Cython winner 时）
```

Stage-0 gate 是唯一 clear image，因为它本身就是经过认证的 V5 bootstrap。其余 section
均先按确定性的 STORE、raw DEFLATE 或 LZMA 选择压缩，再使用 XChaCha20-Poly1305 独立
保护。descriptor 会绑定 codec、raw/packed/cipher size、digest、nonce、tag、ordinal、
target、profile、variant 与 header coverage。替换、复制、删除或降级 section、route、
record、ticket、epoch、manifest 或 anchor 都必须在业务成功前失败。

V5 中，Python 只写出并加载 `libpyo_gate.so`，不会接收 Sector、AOT 或 Cython 的明文
image，也不会直接 `CDLL` 它们。gate 会验证 V5 joint binding，打开当前 record，签发短
生命周期 lease，然后认证、staging、复验并加载所需 image。标准 Android `ctypes` 无法可
移植地直接装载加密的内存 ELF，因此 gate 在需要时使用私有临时文件；加载前后会验证路径、
权限、device/inode、size、digest 与 `/proc/self/maps` 关系，并在失败或 close 时清理。

gate 与 Sector runtime image 是 ARM64 API 24 的 `ET_DYN`，使用窄 export allowlist，
非 ABI symbol 默认隐藏。Android 构建会验证 RELRO、立即绑定、不可执行栈、已剥离的 debug
section、FORTIFY/stack-protector flags 与 build-path remapping。两个报告都会在无本机路径
泄漏的 `runtime_images.stage0` 和 `runtime_images.sector` 中给出实际嵌入 gate/Sector 的
SHA-256、size、ELF type/machine、export、needed library、section、API level 与
RELRO/NOW/NX 验收结果：`--native-publication-report` 与 `--native-size-report`。

release ELF 的清理是强制构建步骤，而非 best-effort 的收尾。固定的 Android CPython ABI SDK
manifest 必须包含 `llvm-objcopy` 的绝对路径及其 SHA-256；每个最终 linker 输出在发布前都会
执行 `llvm-objcopy --remove-section=.comment`。随后对最终 ELF 进行检查，拒绝 debug 或
`.comment` section、Windows 绝对构建路径痕迹，以及构建器显式提供的禁止明文。清理与检查事实
会进入经过验证的 release 输入与 protection fingerprint。这是在减少可见泄漏，不代表选择性
AOT/Cython lowering 可以把任意 Python 自动转换成 C，或自动消除所有可能的明文。

Android gate guard 的范围刻意有限。`strict` 模式会在 TracerPid 非零、异常 preload、已知
注入 runtime mapping marker，或 staged image mapping/permission 事实无效时 fail-closed。
`audit` 会为非 release 构建记录诊断状态。guard stage 会绑定到 gate open、lease issue、
post-Sector acquire、dispatch 与 ratchet commit。这是本地反分析摩擦，而不是可信执行环境，
也不能阻止完全控制进程的攻击者。

#### 对应源码入口

`pyobfuscator/packaging/native_sector.py`，native C 源码、adapter、vendor crypto 和
构建说明位于 `native/`。协议细节见 `native/SECTOR_GRAPH_V3.md` 与
`native/SECTOR_GRAPH_V4.md`。

### 17. Native Function IR v2：已实现的边界

native target 构建会在普通 AST 保护流水线之前自动但保守地执行 lowering。只有 AST
分析器能证明函数的签名、读取范围、值类型和控制流符合受限 native 执行器时，函数才会
被降低。符合条件的函数保留 Python 名称、签名和注解，但函数体变成很小的 facade：它将
不透明 24-byte route、当前 module 的私有绑定 ticket 和参数 tuple 送入认证 native
bridge。对于通用 Native IR 兼容路径，原函数体会编码为 `PYOFIR2`，保存在独立认证的
kind `2` 记录中，不再写进 Python 模块源码。当前 Android V5 hybrid 的 AOT/Cython
winner 则走 backend-bound transaction：kind `3`/kind `4` metadata 绑定 ELF image 和
manifest，原始 winner body 不会作为 `PYOFIR2` 保存在模块源码中。

`PYOFIR1` / `PYOARG1` / `PYORES1` 仅保留给历史产物的 reader 兼容路径；新的 lowering
产生 `PYOFIR2` / `PYOARG2` / `PYORES2`。v2 候选不符合要求时会保留为受保护 Python，
不会静默降级成较弱的 native 格式。

```mermaid
sequenceDiagram
    participant P as Python 调用者
    participant F as 已编译 facade
    participant R as Native Sector Reader
    participant I as C IR 执行器

    P->>F: 调用带类型函数
    F->>R: execute_bound(route, module ticket, arguments)
    R->>R: route 查询 + kind-2 认证
    R->>R: 验证 PYOFNC2 route + ticket 绑定
    R->>R: 只解密当前 IR 记录
    R->>I: 验证 PYOFIR2 + PYOARG2
    I-->>R: typed PYORES2 结果
    R->>R: 成功后 ratchet，并擦除 IR
    R-->>F: 转换后的 Python 结果
    F-->>P: return
```

#### 模块绑定的 native transaction

当前 module record 使用 `PYO_MOD4`：除保护后的源码和 seal 元数据外，它还含有固定的
32-byte module ticket。ticket 由 project token、target、profile、variant、module 标识、
module seal/drift 元数据以及精确的保护后源码字节确定性派生。当前函数记录是
`PYOFNC2` envelope，包含同一个 ticket、不透明 route 与 `PYOFIR2` program。native
`execute_bound(route, ticket, args)` 在执行前要求 ticket 常量时间相等、route 完全相等。

这是一种 release artifact 的完整性关系，不是设备、身份、账号或许可证检查。启用
`--seal-bind` 时，ticket 还会绑定真实的 module seal/drift 上下文；使用
`--no-seal-bind` 时，仅关闭源码/归档 Binder 的该层关系，Sector root 认证、record tag、
route、epoch、ratchet、`PYOFNC2` 与 native record 认证仍然存在。

#### v2 lowering 合约

| 属性 | 必须满足的形态 |
| --- | --- |
| 定义 | 顶层同步 `def`；没有 decorator 或 type comment |
| 签名 | 仅普通位置参数；没有 positional-only、keyword-only、默认值、`*args` 或 `**kwargs` |
| 类型 | 参数为精确 `bool`、`int`、`str` 或 `bytes`；返回为受支持精确类型或 `None` |
| 语句 | 局部变量赋值、`pass`、带类型的 return 路径和结构化控制流 |
| 读取范围 | 参数、可证明已初始化的 local、编码常量，以及下文固定 capability 形态 |
| 表达式 | `not/+/-/~`、算术/位运算、比较、同类型 text/bytes 拼接或重复、短路 `and` / `or` |
| 控制流 | `if` / `elif` / `else`；嵌套 `for name in range(...)`；结构化 `while`；`break`、`continue`、循环 `else` |
| 副作用 | 不允许通用 callable bridge、修改、import、异常、Python 容器或不可建模副作用 |

`for` 仅接受静态可识别的 `range(stop)`、`range(start, stop)` 与
`range(start, stop, step)`，支持负 step，但不会 materialize Python `range`。`while`
仅在其 condition 与 body 同样符合 local-only 子集时可降低。编译器会把结构转为认证的
basic block、local load/store、comparison 与 jump；不会重建 Python function，也不实现
Python iterator protocol。range 的 step 为零、IR 畸形、控制流边错误、显式执行限额命中或
资源失败都会 fail-closed，且不会成功或推进 ratchet。

#### 任意精度整数与 transaction 资源语义

v2 `int` 使用 canonical signed-magnitude 编码及 native base-2^32 limb 表示，不再截断为
signed 64-bit。执行器实现 Python 语义的 floor division/modulo、comparison、shift，以及
负数 bitwise 操作所需的 two's-complement 转换。新的 v2 lowering 固定发出
`max_steps = 0` 与 `max_value_bytes = 0`。这些字段仍是已认证的兼容元数据，供旧记录保持
格式兼容；V5 不会把零或非零 legacy 值当作运行时执行或编码值策略上限。

| 约束 | 上限 / 规则 | 失败后的行为 |
| --- | ---: | --- |
| 参数 | 32 | 裸 `RuntimeError()`，绝不 Python fallback |
| 常量 / 指令 | 已认证的 `u32` count 与精确 image framing | 拒绝畸形 IR 或检查过的分配失败 |
| operand stack / locals | 已认证的 `u16` count 与精确 CFG/type validation | 拒绝畸形 IR 或检查过的分配失败 |
| wire framing | 已认证的 `u32` 长度；必须精确解析且不允许尾随数据 | 执行前拒绝 |
| 单个编码值 | 没有 V5 策略上限；`max_value_bytes` 只是兼容元数据 | fail-closed；不截断、不回绕 |
| native 临时分配 | 检查 `size_t` 算术、allocator 返回与 OS/process 限制 | fail-closed，并擦除已拥有内存 |
| transaction work | 没有 V5 策略 work budget；`max_steps` 只是兼容元数据 | 畸形/认证/runtime 失败时不 ratchet |

V5 native reader 与 Android AOT runtime 保留 `max_steps`、`max_value_bytes` 和
`max_temporary_bytes` 作为已认证的兼容元数据，并继续检查 record/header 一致性，但不会把它们
作为策略性的 work、value 或 temporary-memory 上限。实际物理边界来自精确解析的 image、检查过的
`size_t` 算术、分配结果及 process/OS 限制。畸形数据、溢出、分配、认证、guard 和 native runtime
失败仍会 fail-closed，且不会更新当前 record epoch。

text/bytes 支持在相同 framing 与物理资源约束内拼接和重复；与 Python 一致，负数重复返回
空序列。`0 << huge` 会先返回零，不会先强行把巨大的非负 shift count 转为固定宽度数。负
shift、除零、无效 bigint 编码、显式限额失败或资源耗尽，均走裸 `RuntimeError()`，绝不会
静默切回 Python。V1 record 继续保留历史的 `1 MiB` value 与 `8 MiB` blob 上限。

#### 固定 native capability

执行器不是通用 Python 调用桥。capability ID 作为 IR 的认证内容，仅允许以下固定形态：

| Capability | 可识别的 Python 形态 | native 合约 |
| --- | --- | --- |
| 常量时间比较 | `hmac.compare_digest(left, right)` | 同类型 `str` 或 `bytes`；native text 比较仅接受 ASCII |
| BLAKE2s | `hashlib.blake2s(data, key=optional_key, digest_size=32).digest()` | bytes 输入；可选且有界的 bytes key；固定 32-byte digest |
| 大端解码 | `int.from_bytes(data, "big", signed=False)` | bytes 恰为 2、4 或 8 bytes |
| 大端编码 | `value.to_bytes(width, "big", signed=False)` | 非负值；width 恰为 2、4 或 8，且值必须装得下 |

动态算法名、任意 method/function、动态 attribute 和通用 Python object 生命周期都不是
capability；它们会产生明确的 Python fallback，而不是伪造一套弱 VM。

#### 精确回退与诊断

method、nested/decorated function、默认参数、无类型参数、closure、generator、async、
任意调用、动态 import、globals/locals、attribute、subscript、container、复杂异常、
context manager、reflection、frame/`inspect`/`__code__` 使用、递归及不支持 loop 都继续
保留为受保护 Python。构建日志逐项输出 module、function、line、classification 与 reason，
例如 `dynamic-call`、`closure`、`unsupported-loop`、`unbounded-value` 或
`resource-budget`。传入 `--native-ir-report PATH` 可写出 lowered/fallback 记录、
capability 总数、最大 loop depth、instruction count、bigint width 与 budget 信息。

#### Native-only 记录边界

kind `2` 记录强制 flags 为零，普通 module/resource 的 `read`、`exists`、`children` API
均无法访问。当前 v2 record 只能经 `execute_bound` 查询：reader lock 内先认证并解密一条
record，验证 `PYOFNC2` 的 ticket/route envelope，再验证精确长度、value type、operand、
CFG 可达性、stack/local shape、capability 和全部 typed return 路径。历史 `PYOFIR1` 仅能经
unbound compatibility entry point 使用；裸 `PYOFIR2` record 会被拒绝。

只有执行与 result encoding 都成功，record epoch 才会前进。参数/IR 错误、算术失败、
route 缺失和其他所有失败调用都不会 ratchet。明文 IR、envelope、bigint limb、临时值、
validator state、执行栈和 native result buffer 会在 cleanup 时擦除。Windows 通过 abi3
reader 的 `execute_bound` 提供入口；Android C ABI 为
`pyo_android_sector_execute_bound`。两个目标都不会为已降低函数重建 Python code object。

这仍不是可信执行环境。控制本地进程的攻击者可以观察参数/结果、反复调用 transaction、
跟踪 native 行为、在记录使用时 dump 内存或逆向 executor。Native IR v2 移除的是已降低
函数体进入 Python `compile()` 的路径，把分析目标移到认证 native 执行链；它不承诺绝对
机密性。Android Maximum 增加上文所述的有限 native guard，但不加入设备绑定、许可证、
账号管理、网络授权或 trusted execution environment。

### 18. 配置、profile 与确定性

`adaptive` 和 `maximum` 不是两套不同语义。两档都遵守相同的安全回退规则，主要区别
是状态图预算、Vault shard/dialect 数量、ZIP/ledger 方言、记录分片密度和 native
冷路径成本。`adaptive` 面向日常交互和较小产物；`maximum` 允许更大体积、更长构建
和更高启动成本，但仍需要通过语义验证。

`seed` 与 `--variant-id` 驱动名称、状态 ID、Vault 分片、CFF dispatcher/descriptor
布局、ZIP grammar、Sector record 布局和 native helper variant。完整输入、profile、
target、variant、锁定工具链和密钥输入相同时，构建应保持字节级可复现；更换 seed 或
variant 只改变构建变体，不应被误解为唯一安全措施。

```text
同一输入 + seed + profile + target + variant + 工具链
    -> 同一 AST 变换结果
    -> 同一 descriptor/record 布局
    -> 同一 native variant
    -> 同一输出字节
```

### 19. 日志、heartbeat、预算与验证

构建日志的作用是告诉开发者“哪些真实保护被启用、哪些结构被跳过以及花了多少时间”，
而不是在 release 运行时泄露内部结构。重要统计包括：

- 每个 pass 的耗时、节点增量和验证结果；
- CFF 函数数、dispatcher 方言、descriptor store、状态/边数量和回退原因；
- Vault 条目、lane、shard、dialect、ticket 和 epoch rewrite 数；
- 项目模块、资源、catalog、ledger fragment、record chain 和 handoff 数；
- native target、backend、variant、工具链 fingerprint 和输出体积；
- 失败原因、跳过原因和当前 heartbeat。

转换和 native 构建阶段保持持续进度日志、可中断性和 profile 预算。输出 AST、Marshal、
ZIP/native record 在写盘前应完成语法、认证、目标版本和语义 smoke；失败时不应留下
一个看似成功的半成品。

建议把验证分为四层：

1. **结构验证**：`py_compile`、AST 可重新编译、ZIP 可读取、native ABI/ELF/目标信息
   正确。
2. **语义验证**：原始、变换后、包装后和最终运行结果对比 stdout、stderr、退出码、
   异常类型、全局状态、反射和资源访问。
3. **完整性负例**：修改 anchor、route、descriptor、tag、epoch、record、handoff、
   native reader 或源码 fingerprint 后，必须在业务输出前失败。
4. **覆盖面验证**：确认未导入模块没有在启动时整体明文落地，且动态 import/资源都被
   显式发现或明确拒绝。

### 20. 如何阅读生成的 output.py

面对普通源码输出，可以按以下顺序定位，而不是从第一行开始顺读：

1. 找到最外层完整性和运行时 helper，确认是否启用 `--seal-bind`。
2. 区分模块初始化代码、Vault decoder、Dataflow witness、CFF dispatcher 和业务
   block；它们的职责不同。
3. 从 `exit` state、dispatcher 条件和 edge descriptor 反向建立状态图。
4. 跟踪具体 callsite 的 ticket、context、witness、route 和 epoch，而不是只搜索一个
   `decode` 函数。
5. 对 ZIP 输出先确认 facade/bootstrap，再检查 descriptor、anchor、handoff 和 raw
   ledger；不要把 Central Directory 当成完整业务目录。
6. 对 native 输出先确认 target/ABI，再从 Stage-0、Main Reader、Sector route 和
   record authentication 追踪按需读取边界。

这套阅读顺序也是项目测试和维护时的分层边界：AST pass 负责语义，包装层负责载荷和
记录，native reader 负责容器认证与按需读取。任何层都不应把“更难读”当作不验证
语义的理由。

### 21. 运行时辅助、可选 Pass 与兼容层

仓库中的 `transforms/` 目录比一次普通 CLI 调用实际执行的路径更大。这里同时保留了
实验实现、历史实现、回归对照实现和旧导入路径兼容层，原因是它们对测试、迁移和分析
仍然有价值。一个模块出现在源码树中，并不表示每次构建都会运行它，也不表示它就是
正式 release 的安全边界。

#### 21.1 实际默认 Pass 顺序

普通源代码变换由 `pyobfuscator/core/pipeline.py` 编排。下面是高层顺序；进入某个
Pass 后，它仍可能根据节点类型、作用域或语义风险跳过单个节点：

```text
读取并解析源码
  -> 可选的本地秘密审计/降级
  -> builtin 字面量规范化
  -> 整数/字面量改写
  -> 删除 docstring 与类型提示
  -> import 间接化（项目封装需要保留 import 时例外）
  -> 可选异常追踪
  -> 作用域感知的变量重命名
  -> 分配 seal 绑定名称
  -> builtin capability 间接化与主模块 guard 改写
  -> Dataflow Shield
  -> String Vault
  -> production ControlFlowFlattener
  -> 再次整数改写与 ConstantPoolBuilder
  -> AST 校验与源码生成
  -> source-token 或 code-object 完整性绑定
```

这个顺序直接关系到语义。重命名前必须先分类名称；项目级封装保留的跨模块 import
必须先加入保留集合；seal、drift 和 capability 名称必须在 Vault、CFF 与其他消费方
生成之前分配。每个 `_apply()` 阶段都会修正位置信息并尝试编译中间 AST，因此语法
不合法的结果不会被当作成功的 Pass 输出。

下面的表按职责说明当前主要模块、默认状态以及安全回退方式：

| 模块 | 默认状态 | 主要职责 | 常见跳过或回退 |
| --- | --- | --- | --- |
| `core/pipeline.py` | 默认入口 | 编排 Pass、校验、日志、完整性和输出 | 配置不合法时拒绝构建 |
| `core/config.py` | 默认策略 | 管理 profile 预算和功能开关 | 不支持的 profile 直接拒绝 |
| `core/security_audit.py` | 可选审计 | 发现可从源码直接分析的输入/密码比较 | 提供发现结果，不等于秘密保密 |
| `runtime/builtins.py` | 默认启用 | 将安全的 `True`、`False`、`None` 形式改写为运行时表达式 | 作用域敏感名称保持不变 |
| `runtime/imports.py` | 默认启用时使用 | 将简单 import 改写为运行时导入表达式 | 项目封装或不安全情形保留原 import |
| `runtime/injectors.py` | 混合 | 元数据处理、capability helper 和可选注入器 | 每个 helper 都有独立安全检查 |
| `runtime/side_effects.py` | 可选/遗留 | 插入类似初始化的副作用 | 不是默认安全边界 |
| `structure/rename.py` | 默认启用 | 作用域感知的私有标识符重命名 | 保留保留名、公开名和反射相关名称 |
| `data/literals.py` | 默认启用 | 改写整数和字面量表达式 | 不安全值保持原样 |
| `data/constant_pool.py` | 默认启用 | 拆分并重建字面量材料 | 不支持的常量保留原值 |
| `data/string_vault.py` | 默认启用 | 分片并在运行时恢复字符串 | 对不安全字符串跳过 |
| `data/dataflow_shield.py` | 默认启用 | 为真实值增加带状态的数据流材料 | 作用域或副作用模式不安全时跳过 |
| `data/portable_vm.py` | 显式/参考路径 | 将受限函数降为 AST IR | 报告不支持的语法，不强行转换 |
| `control_flow/flatten.py` | 默认启用 | 生产版 CFF 和 descriptor dispatcher | 函数不安全时跳过 |
| `control_flow/opaque.py` | 支持模块 | 为真实 guard 和 route 提供谓词 | 单独使用不能保护业务代码 |
| `control_flow/anti_analysis.py` | 可选/遗留 | 生成不透明谓词层级 | 默认不启用 |
| `control_flow/tiered.py` | 遗留 | 旧版分层字面量和状态机 Pass | `ENABLE_LEGACY_TIERED=False` |
| `control_flow/apocalypse.py` | 遗留/实验 | 旧版假谓词、活垃圾块和链式状态机 | `ENABLE_LEGACY_APOCALYPSE=False` |
| `control_flow/junk_blocks.py` | 辅助/遗留 | 提供合成计算模板 | 不是主要保护机制 |
| `security/integrity.py` | 启用完整性时默认使用 | 源码/代码绑定以及 seal/drift 材料 | `--no-seal-bind` 关闭 binder 层 |
| `security/secret_verifier.py` | 可选 | 对有限的本地口令比较做降级 | 形状含糊或涉及反射时拒绝 |
| `packaging/project.py` | ZIP/项目路径 | 解析模块、资源并组装层 | 动态 import 需要显式包含 |
| `packaging/zip_container.py` | ZIP 路径 | 认证 facade、handoff 和 ledger | 层元数据无效时构建失败 |
| `packaging/native_sector.py` | native 路径 | 目标、reader、sector 和后端编排 | 缺工具链或 ABI 时失败关闭 |
| `utils/log.py`、`utils/names.py` | 支持模块 | 进度/heartbeat 和确定性命名 | 单独不提供保护 |

#### 21.2 元数据辅助模块

`DocstringStripper` 删除模块、函数和类开头的字符串表达式。它减少了直接可读的
文档和声明元数据，但不是加密；依赖 `__doc__` 的代码可能因此改变行为。
`TypeHintStripper` 删除函数注解，并将带值的注解赋值改成普通赋值。依赖
`__annotations__` 或公开反射结果的项目必须执行语义测试，必要时应保留这些元数据。

`SnippetPool` 收集简单语句，并向注入器提供深拷贝后的材料。它拒绝包含 `yield`、
`await` 等异步构造的片段。收集本身没有运行时效果；只有某个可选注入器实际消费
这些片段时，才会改变生成代码。

#### 21.3 运行时 capability 间接化

默认路径中的主动运行时辅助是 `MainDisguiser`。它承担两个相关职责：

1. 将 `__name__ == '__main__'` 主模块判断改写成生成的 selector/state machine。
   生成代码通过运行时表达式获取模块命名空间，而不是保留一个稳定的固定 tuple 路由。
2. 将配置允许的 direct builtin 调用改成按调用点生成的 helper。默认覆盖 `print`、
   `input` 和 `open`。每个 helper 从打乱的 key share 中恢复 builtin 名称，校验
   ticket/descriptor 状态，更新 epoch 和 codebook，然后从当前 builtin 命名空间解析
   可调用对象。

这个 helper 是保守的。`globals`、`locals`、`vars`、`eval`、`exec`、`compile`、
`__import__` 和 `getattr` 涉及作用域或反射，默认不会作为普通 capability 自动重定向。
如果局部或全局绑定遮蔽了某个 builtin，也不会覆盖它。`--capability NAME` 可以增加
允许的可移植 builtin，但增加后仍然需要对其行为做语义测试。

启用 seal binding 时，模块 drift 会被 capability 状态消费，因此 helper 是完整性图
中的真实节点，而不是装饰性包装。使用 `--no-seal-bind` 时，capability 路由仍然存在，
只是不会向模块注入可选的源码/归档 seal 与 drift 上下文。

#### 21.4 import 间接化及其边界

`ImportDynamicer` 会把简单的 `import x` 和 `from x import y` 改成由 `__import__`
驱动的赋值表达式。这会削弱单文件输出中的固定静态 import 形状。项目级封装通常会
保留 import，并在解析本地模块图时保持包身份、相对导入、循环导入和跨模块名称的
正确性。

无法从源码证明的动态 import 不会被猜测。构建会要求显式提供对应的
`--include-module`。import 改写不是模块加密，也不能自动发现运行时拼接出来的模块
名称；项目必须显式覆盖所需的动态模块和资源。

#### 21.5 可选异常追踪

`ExceptionInjector` 由 `EXCEPTION_TRACE_ENABLED` 控制，默认配置中关闭。启用后，
它会包装部分可能抛异常的赋值和表达式，在 `except`、`else`、`finally` 路径中更新
滚动 trace，并重新抛出原始异常。它跳过 generator、async 语句，并使用保守的候选
判断。

这类 trace 让真实执行状态可以进入完整性逻辑；它不是异常劫持器、traceback 隐藏器，
也不是 binder 的替代品。依赖异常身份、traceback 形状或特殊 `finally` 行为的代码，
必须在启用前测试这些契约。

#### 21.6 副作用和假结构辅助器

`SideEffectInjector` 可以插入属性写入或一个小型 fake logger 类。
`runtime/injectors.py` 中的 `FakeImportTrap`、`FakeClassInjector` 和
`FakeDecryptRoutine` 是辅助/实验接口，不应被当作更强的 release 边界。一个生成的
操作只有在删除它会改变真实认证值、路由、输出或必需状态时才有意义；如果删掉它
完全不影响运行，它只是分析噪声。

`CryptoFakeInjector` 也遵守同一原则。它的 S-box、模幂表达式和字节表可能看起来像
密码学代码，但它们不替代 ZIP/Sector record 使用的认证密码学实现，也不得被描述为
加密或秘密存储。

#### 21.7 遗留控制流 Pass

`AntiDecompile` 会生成较深的不透明谓词层级和合成分支。`TieredObfuscator` 是较早的
分层字符串/整数和简单状态机 Pass。`ApocalypseObfuscator` 组合旧版假谓词、活垃圾、
死块和链式状态机。`junk_blocks.py` 则提供涉及类、迭代器、上下文管理器、假文件/套接字
操作和类密码循环的合成模板。

这些模块用于解释历史样本和支持定向实验，但生产流水线默认不启用它们。相关开关是
`ENABLE_LEGACY_TIERED` 与 `ENABLE_LEGACY_APOCALYPSE`，默认值均为 `False`。它们
不是 native 保护、密码学、反调试机制或可信执行环境，可能增加体积、启动时间、静态
噪声和语义风险。发布构建应优先使用生产版 `ControlFlowFlattener`、Vault、Dataflow
Shield、完整性图和认证封装。

#### 21.8 Portable VM / IR 参考路径

`data/portable_vm.py` 包含受限的 AST-to-IR 编译器和生成式运行时。它会扫描嵌套定义、
generator、`async`/`await`、`try`、`with`、`nonlocal`、frame 检查以及其他动态特性，
并把它们记录为明确的跳过原因。安全的赋值、表达式、分支、循环、调用、返回和选定
目标会被转换成结构化 record。运行时解码、解释并按每条 record 的 epoch token 重新打包。

它不是完整的 Python 实现，也不会自动保留所有 descriptor、closure、traceback、反射、
import、generator、coroutine 或 metaclass 细节。`lowered` 只表示受限编译器接受了该函数；
带原因的 `skipped` 才是无法证明安全时的正确结果。

Native Sector Reader 有独立的 native-core/IR 边界。Python 参考 helper 接受的函数，
不会自动被编译成 `.pyd` 或 `.so`；native 构建日志才是最终是否进入 native 的权威记录。

#### 21.9 兼容层与重复路径

当前分组路径是规范入口：

```text
pyobfuscator.core.pipeline
pyobfuscator.transforms.control_flow.flatten
pyobfuscator.transforms.runtime.builtins
pyobfuscator.transforms.data.portable_vm
pyobfuscator.transforms.security.integrity
pyobfuscator.packaging.project
pyobfuscator.packaging.zip_container
pyobfuscator.packaging.native_sector
```

旧导入路径仍由轻量 `sys.modules` 重定向保持兼容，例如
`pyobfuscator.pipeline`、`pyobfuscator.transforms.flatten` 和
`pyobfuscator.transforms.builtins`。重定向只改变导入位置，不改变算法。新代码应使用
分组路径，以便所有权、测试和后续维护保持清晰。

顶层便捷模块如 `pyobfuscator/native_sector.py`、`pyobfuscator/zip_container.py` 和
`pyobfuscator/portable_vm.py` 也是兼容入口，而不是独立的安全引擎。直接运行这些
helper 文件可以用于局部实验，但不是受支持的根 CLI 使用方式。

#### 21.10 发布前如何选择可选 Pass

启用非默认辅助器前，至少检查以下问题：

1. 删除它是否会改变真实的认证值、路由、状态迁移、输出或必需副作用？
2. 它是否保持作用域、import 顺序、异常类型、traceback 要求、反射、generator 和
   async 行为？
3. 构建日志是否报告了变换节点数量和跳过原因？
4. 测试是否覆盖成功、失败、畸形输入和重复调用？

如果第一个答案是否定的，结构就是噪声；如果第二个答案不确定，就应保留原始形式或
使用文档化回退。代码变长本身不能证明安全边界更强。

## 安全说明

- 应将混淆视为软件加固的一层，而不是在不可信设备上实现代码机密性的密码学方案。
- 本地攻击者仍可在执行时观察参数、返回值、已解封模块、native 调用和控制流。
- Native reader 可以减少默认 Python 层的暴露并提高逆向成本，但不会把客户端机器
  变成可信执行环境。
- 当授权、撤销或秘密验证必须保持在你的控制范围内时，应在本仓库之外使用相应机制。

## 许可证

PyObfuscator 采用 Apache License 2.0，完整条款见 [LICENSE](LICENSE)。

该许可证允许个人和企业免费或商业使用、修改、分发、再许可及销售本项目和其衍生作品，但再分发时必须遵守许可证条件，包括附带许可证、保留适用声明，并对修改过的文件作出显著标记。Apache-2.0 还包含贡献者授予的明确专利许可。

第三方组件仍遵循各自原始许可证；详情见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 及 `native/vendor/` 下的许可证文件。
