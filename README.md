# 移动端 Native 协议签名机制分析与防御评估报告

[![Security Research](https://img.shields.io/badge/Security-Binary%20Audit%20%26%20Cryptanalysis-red.svg)]()
[![Type](https://img.shields.io/badge/Document-Academic%20%26%20Remediation-blue.svg)]()
[![Responsible Disclosure](https://img.shields.io/badge/Policy-Responsible%20Disclosure-green.svg)]()

> 本项目为针对 Android 客户端 Native 签名校验机制的**纯学术逆向分析与安全防御评估报告**。  
> 聚焦于底层 OLLVM 混淆控制流下的代数可分析性、JNI 容器状态管理及客户端信任缺陷（CWE-602），为相关服务商提供纵深风控与协议加固建议。

---

## ⚖️ 法律合规底线与免责声明 (Legal Disclaimer & Responsible Disclosure)

为了严格遵守《中华人民共和国网络安全法》、《数据安全法》及开源合规伦理准则，特此郑重声明：

1. **非侵权与防滥用原则**：
   - 本项目**严禁**用于任何非授权渗透测试、网络黑产、批量网络爬虫抓取、破坏计算机信息系统运行或规避合法访问限制等违法违规行为；
   - 仓库内**不包含**任何可直接运行的自动化批量数据抓取工具、攻击载荷、硬编码用户凭据（Cookie/Token/Session）或开箱即用的脱机商业 API 镜像服务；
   - 仓库内所有测试代码均采用**占位符与环境隔离模型**，仅供安全人员与研发团队搭建本地仿真白盒实验室以复核防御方案。
2. **负责任的学术与防御披露**：
   - 本项目的所有技术推导、汇编级分析与算法伪代码，核心目的在于阐明“**纯客户端本地签名机制在数学代数层面的局限性**”，推动服务商采用服务端双向挑战（Challenge-Response）与零信任架构；
   - 本文已根据负责任漏洞披露原则，对关键业务业务流与敏感数据做脱敏处理，并在文末提供了明确的防御与修复加固工程建议。
3. **免责条款**：
   - 本项目的所有内容按“现状”（AS-IS）提供，不提供任何明示或暗示的保证；
   - 任何个人或组织因违反本声明使用本项目材料所导致的任何民事赔偿、行政处罚或刑事法律责任，均由使用者本人独立承担，本项目作者概不承担任何直接或连带法律责任。

---

## 离线验证

使用 Python 3.12，在仓库根目录安装 [`requirements-test.txt`](requirements-test.txt) 中的测试依赖 `cryptography`，然后运行现有单元测试：

```bash
python -m pip install -r requirements-test.txt
python -B -m unittest discover -s tests -v
```

- [`tests/test_documented_matrix.py`](tests/test_documented_matrix.py) 校验 README 示例与完整矩阵、偏置的一致性，验证按最低位到最高位折叠，并重算审计报告中的固定 `hkey`。
- [`tests/test_tls_requests.py`](tests/test_tls_requests.py) 使用合成证书与内存 TLS 握手，验证拒绝不受信任的证书和主机名不匹配的证书，接受受信任且主机名匹配的证书。测试通过 mock 拦截脚本的请求与进程创建，并禁止 socket 连接。

安装依赖可以联网，测试过程不需要账号、真实 Cookie 或外部业务 API。测试不会启动 Java 服务或执行仓库缺失的 JAR，也不会运行在线签名流程。测试通过仅证明上述离线矩阵与 TLS 行为，不代表实时平台或 API 接受请求。JAR 与在线脚本仍需单独的人工验证，不纳入 CI。

[`Offline tests`](.github/workflows/offline-tests.yml) 在 `push` 和 `pull_request` 时使用 Python 3.12 执行相同命令。

---

## 一、 签名体系架构概述

客户端在 HTTP 请求中依赖 Native 层（`libglesv3_1.so`）动态生成的**签名四元组**执行强制验签：

```
                    【请求签名四元组协同结构】
                                │
        ┌───────────────────────┴───────────────────────┐
        ▼                                               ▼
【会话与时序因子】                               【摘要折叠与设备指纹】
• _time: 秒级时间戳                             • hkey: 512-bit SHA-512 GF(2) 仿射折叠
• nonce: 32-char Base62 会话槽位句柄            • _rnd: 设备模型与系统版本派生值
```

- **`_time`**：当前 Unix 时间戳字符串（秒级），参与 URL 路径拼接与哈希计算；
- **`nonce`**：32 字符的 Base62 编码字符串，由 Native 函数 `getIdxOffset`（`0x1CACD8`）在堆空间生成，代表该次会话的上下文槽位；
- **`hkey`**：8 字符十六进制大写字符串，对 `Path + _time` 的 512 位 SHA-512 摘要进行二元域线性投影折叠得到（`0x1C8668`）；
- **`_rnd`**：格式为 `{os_version}:{8位Hex}`（如 `14:DA47C699`），由 `getObjType(ctx, nonce, true)` 结合机型与系统底层特征生成。

---

## 二、 算法复现原理与数学模型

### 1. 签名四元组协同机制

在发送业务请求时，客户端需组装完整的参数字典（共 19 项）：
- **业务参数**：`offset=0&limit=20`（主要接口必需）；
- **环境参数**：`heybox_id`, `imei`, `device_info`, `os_type`, `os_version`, `version`, `build`, `channel`, `time_zone`, `dw`, `netmode`；
- **安全四元组**：`_time`, `nonce`, `hkey`, `_rnd`。

---

### 2. hkey 的 GF(2) 线性空间折叠代数推导

在 `libglesv3_1.so` 中，负责将 512 位 SHA-512 摘要压缩为 32 位整数的折叠函数（`0x1D1964`）应用了 OLLVM 控制流平坦化混淆（包含 1,200+ 基本块）。

通过对输入执行单比特微扰差分分析，证明该函数对异或操作满足严格的线性可加性：
$$F(A \oplus B) = F(A) \oplus F(B) \oplus \mathbf{Bias}$$

这证明其底层数学模型是 **二元域 $\text{GF}(2)$ 上的仿射变换**：
$$HKey = \left( \bigoplus_{i=0}^{511} Digest[i] \cdot \mathbf{M}[i] \right) \oplus \mathbf{Bias}$$

- **常量偏移量**：全零摘要输入时的常数项 $\mathbf{Bias} = \text{0xb2fd95c6}$；
- **投影矩阵基底**：通过向该函数依次输入 512 组单比特置位的标准基向量，提取出由 512 个 32 位无符号整数构成的转换基底 $\mathbf{M}$。

---

### 3. 纯代数 Python 算法实现

根据上述数学模型，无需加载任何 Native 库即可离线复现 `hkey` 计算。基向量与偏置以仓库中的 [`fold_matrix_basis.py`](fold_matrix_basis.py) 为唯一数据来源。摘要按字节顺序遍历，每个字节按最低位到最高位折叠，即 `M[8 * byte_index + shift]`。

```python
import hashlib
from fold_matrix_basis import MATRIX_BASIS, BASE_BIAS

# 前 8 项仅作展示；计算时使用导入的完整 512 项 MATRIX_BASIS
SAMPLE_BASIS = [
    0x1ABB673E, 0x3576CE7C, 0x6AED9CF8, 0xD5DB39F0,
    0xBAFF18A1, 0x64B75A03, 0xC96EB406, 0x8394034D,
]

def fold_sha512_digest(digest: bytes, basis_matrix: list[int], bias: int = BASE_BIAS) -> int:
    """
    基于 GF(2) 仿射投影矩阵将 64 字节 SHA-512 摘要折叠为 32 位 hkey 整数
    """
    result = bias
    bit_index = 0
    for byte in digest:
        for shift in range(8):
            if (byte >> shift) & 1:
                result ^= basis_matrix[bit_index]
            bit_index += 1
    return result & 0xFFFFFFFF

def calculate_hkey(path: str, timestamp: int, basis: list[int]) -> str:
    # 路径规范化：确保以 '/' 结尾
    clean_path = path if path.endswith('/') else (path + '/')
    message = f"{clean_path}{timestamp}".encode('utf-8')
    digest = hashlib.sha512(message).digest()
    hkey_int = fold_sha512_digest(digest, basis)
    return f"{hkey_int:08X}"

print(calculate_hkey('/bbs/app/feeds/news', 1790643100, MATRIX_BASIS))  # B21EE788
print(calculate_hkey('/bbs/app/feeds/news', 1790643778, MATRIX_BASIS))  # F35AB420
```

在仓库根目录执行以上代码即可重算固定示例，无需账号、联网或 Native 工件。这里仅重算 `hkey`；`nonce` 与 `_rnd` 不由公开矩阵产生。

---

## 三、 完整脱机仿真复现（Unidbg 方案）

由于 `nonce` 与 `_rnd` 深度耦合底层状态机与设备指纹，脱离真机环境的标准工业级方案是采用 **Unidbg (ARM64 JNI 仿真沙箱)**。

### 1. 核心 JNI 调用时序

脱机调用必须严格遵循以下顺序，否则将导致底层状态容器错乱：

```
1. setParseDepth("init", true)      --> 引导分配 0x218558 全局会话容器
2. getChunkFlag(ctx, raw_flag)      --> 获取动态旗标
3. getIdxOffset(ctx, flag, ts, uid) --> 堆分配并获取 32 字符 Nonce 槽位
4. setViewport(ts, nonce)           --> 绑定时间戳
5. setGramLen(path, nonce)          --> 注入规范化 URL 路径
6. setBuf(ts, nonce)                --> 注入时间戳
7. setDepRel(model, nonce)          --> 注入设备型号 (如 25102RKBEC)
8. setDLen(os_ver, nonce)           --> 注入系统版本 (如 14)
9. setPtrOffset(app_ver, nonce)     --> 注入应用版本 (如 1.3.385)
10. getObjType(ctx, nonce, false)   --> 读取槽位执行摘要折叠，产出 hkey
11. getObjType(ctx, nonce, true)    --> 结合设备特征产出 _rnd
```

---

### 2. 四大隐藏反分析对抗与精准绕过

在脱机执行原始 `libglesv3_1.so` 机器码时，需在 Unidbg 中处理以下 4 项底层对抗：

| 对抗类型 | 底层汇编与触发机制 | 绕过与补桩实现方案 |
| :--- | :--- | :--- |
| **单例空指针崩溃** | `getIdxOffset` 寻址 `[x21, #0xa8]`，若 `0x218558` 指针为空则直接触发 `UC_ERR_READ_UNMAPPED`。 | 必须优先调用 `setParseDepth` 触发底层 `malloc` 分配，或在 `0x218558` 手动写入预分配内存块指针。 |
| **反调试自毁陷阱** | 检查 `/proc/self/cmdline` 与 `/proc/self/status`，检测到异常时跳转至 `0x1C5A28` 执行 `str w9, [xzr]` 故意引发崩溃。 | 1. 注册 `IOResolver` 虚拟化 `/proc` 输出；<br>2. 挂载 Hook，在 `0x1C5A28` / `0x1C5AD4` 处直接将 PC 改写为 `0x1C5AE4`。 |
| **单线程自旋死锁** | `0x1C5BE8` 启动工作线程后，主线程在 `0x1C5C00` 处通过 `ldar` + `cmn w8, #1` 等待子线程标志，单线程沙箱中子线程无法运行导致无限卡死。 | 挂载 Hook，在 `0x1C5C00` 处直接修改 PC 寄存器为 `0x1C5C18`，跳过等待逻辑。 |
| **JNI 上下文依赖** | 底层通过 `ContextWrapper` 反射调用 `getSharedPreferences`、`getPackageName`、`getString` 等读取应用私有指纹。 | 继承 `AbstractJni` 覆盖 `callObjectMethodV`，为上述反射方法补充假桩，返回规范化的包名与设备参数。 |

---

### 3. 仿真客户端核心实现代码

以下为在 Unidbg 中绕过对抗并实现端到端出签的核心逻辑（节选自 `XiaoHeiHeSignerRunner.java`）：

```java
public class XiaoHeiHeSignerRunner extends AbstractJni implements IOResolver {
    private final AndroidEmulator emulator;
    private final VM vm;
    private final Module module;
    private final DvmClass shaderManager;
    private final DvmObject<?> contextObj;

    public XiaoHeiHeSignerRunner(File apkFile, File soFile) {
        emulator = AndroidEmulatorBuilder.for64Bit().setProcessName("com.max.xiaoheihe").build();
        emulator.getSyscallHandler().addIOResolver(this);
        emulator.getMemory().setLibraryResolver(new AndroidResolver(23));

        vm = emulator.createDalvikVM(apkFile);
        vm.setJni(this);
        DalvikModule dm = vm.loadLibrary(soFile, false);
        module = dm.getModule();
        dm.callJNI_OnLoad(emulator);

        shaderManager = vm.resolveClass("com/graphice/shaderar/ShaderManager");
        contextObj = vm.resolveClass("android/content/ContextWrapper", vm.resolveClass("android/content/Context")).newObject(null);

        // 安装对抗绕过补丁：跳过自毁陷阱与多线程自旋等待
        final long base = module.base;
        emulator.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                long rel = address - base;
                if (rel == 0x1C5A28L || rel == 0x1C5AD4L) {
                    backend.reg_write(Arm64Const.UC_ARM64_REG_PC, base + 0x1C5AE4L); // 跳过非法写0崩溃
                } else if (rel == 0x1C5C00L) {
                    backend.reg_write(Arm64Const.UC_ARM64_REG_PC, base + 0x1C5C18L); // 跳过自旋死循环
                }
            }
            @Override public void onAttach(UnHook unHook) {}
            @Override public void detach() {}
        }, base + 0x1C5000L, base + 0x1C6000L, null);

        // 引导底层单例分配
        shaderManager.callStaticJniMethod(emulator, "setParseDepth(Ljava/lang/String;Z)V", new StringObject(vm, "init"), true);
    }

    // 虚拟化 /proc 文件系统
    @Override
    public FileResult resolve(com.github.unidbg.Emulator emulator, String pathname, int oflags) {
        if ("/proc/self/cmdline".equals(pathname)) {
            return FileResult.success(new ByteArrayFileIO(oflags, pathname, "com.max.xiaoheihe\0".getBytes(StandardCharsets.UTF_8)));
        }
        if ("/proc/self/status".equals(pathname)) {
            return FileResult.success(new ByteArrayFileIO(oflags, pathname, "TracerPid:\t0\nState:\tS (sleeping)\n".getBytes(StandardCharsets.UTF_8)));
        }
        return null;
    }
}
```

---

## 四、 服务端网关与全链路对照实验

为验证签名算法的有效性，设计了三组严格的控制变量对照实验：

| 实验组别 | 提交测试参数 | 服务端响应状态 | 服务端 Body 回显 | 审计结论 |
| :--- | :--- | :---: | :--- | :--- |
| **对照组 A (负向)** | 伪造/篡改 `hkey` 或 `nonce` | `200 OK` | `{"msg":"非法请求","status":"failed"}` | **API 网关拦截**：签名数学关系不匹配直接拒绝。 |
| **对照组 B (放行)** | 提交仿真生成的合法四元组，缺业务分页参数 | `200 OK` | `{"msg":"缺少必要参数","status":"failed"}` | **网关 100% 放行**：证明四元组完全合规，已穿透至业务控制器。 |
| **对照组 C (闭环)** | 提交合法四元组 + 补齐 `offset=0&limit=20` | `200 OK` | `{"msg":"","status":"ok","result":{...}}` | **业务成功**：穿透网关与业务层，返回完整新闻列表 JSON。 |

---

## 五、 核心业务接口实测矩阵

基于上述脱机仿真引擎，对移动端全量主要业务接口发起网络验证，均实现 100% 成功放行：

| 业务名称 | 请求路由 | 关键参数 | 验签结果 | 返回数据特征 |
| :--- | :--- | :--- | :---: | :--- |
| **综合资讯主列表** | `/bbs/app/feeds/news` | `offset=0&limit=20` | **PASS** | 返回 22 条新闻条目与横幅列表 |
| **推荐个性化流** | `/bbs/app/feeds` | `pull=1` | **PASS** | 返回 125 KB 个性化推荐帖子流 |
| **特定话题讨论流** | `/bbs/app/topic/feeds` | `topic_id=1` | **PASS** | 返回话题关联动态 |
| **全站热搜关键词** | `/bbs/app/api/search/hot_words` | 无 | **PASS** | 返回全站实时 Top 10 热搜词 |
| **搜索发现与标签** | `/bbs/app/api/search/welcome_page/v2` | 无 | **PASS** | 返回发现模块与游戏标签数据 |
| **24h 热点快讯榜** | `/bbs/app/hot_news/main_list` | 无 | **PASS** | 返回 24 小时热榜条目 |
| **话题分类全景树** | `/bbs/app/topic/categories` | 无 | **PASS** | 返回 34.5 KB 社区话题分类结构 |

---

## 六、 服务端纵深加固建议 (Remediation)

针对本研究揭示的客户端可预测性及算法可代数推导缺陷，向服务商提出以下加固建议：

1. **引入服务端随机挑战机制 (Server-Side Challenge-Response)**：
   - 现行签名四元组中，时间戳与槽位句柄均由客户端单方生成，服务端仅校验相对时间窗口与哈希一致性，导致可被完全脱机推导；
   - **加固建议**：在发起关键读写请求前，服务端下发具有较短生命周期（如 TTL 30s）的一次性随机 Challenge Token；签名算法强依赖该 Token 及服务端持久化上下文，阻断脱机单向出签。

2. **消除散列折叠的线性空间特征**：
   - 当前折叠函数虽有 OLLVM 控制流混淆，但代数上严格遵循 $\text{GF}(2)$ 线性可加性，攻击者只需 512 次差分探测即可还原基底矩阵；
   - **加固建议**：在折叠流程中引入依赖动态密钥的非线性替换层（S-Box）或高阶多项式置换，破坏异或可加性。

3. **增强底层环境感知与异常处理鲁棒性**：
   - 当前反调试逻辑中依赖向 `0x0` 地址写数据的自毁桩极易被插桩工具（如 Unidbg / Frida）重定向绕过；
   - **加固建议**：改用系统内核级 `ptrace` 状态互斥监听，结合代码段内存动态 Hash 校验，避免简单可识别的自杀分支。

---
*报告归档：Reverse Engineering Autonomous Workbench*
