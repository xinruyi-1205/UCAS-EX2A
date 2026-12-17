# 实验 2A · ROP 利用复现

本目录是报告第 16–25 页对应的源码与原始取证记录。五个目标均为归档内未修改的 32 位 ELF；执行前后 SHA-256 一致。

| 样本 | 原始相对路径 | payload | 关键观察 | 结果 |
|---|---|---:|---|---|
| ret2text | `ret2text/ret2text` | 116 B | 命中 0x0804863a 的 `mov [esp], "/bin/sh"`，进入 `system@plt` | PASS |
| ret2shellcode | `ret2shellcode/ret2shellcode` | 116 B | `strncpy` 后 buf2 为 25 字节 shellcode，返回后 EIP=0x0804a080 | PASS |
| ret2syscall | `ret2syscall/rop` | 144 B | `int 0x80` 时 eax=11、ebx=`/bin/sh`、ecx=edx=0 | PASS |
| ret2libc1 | `ret2libc1/ret2libc1` | 124 B | `system@plt` 入口 `[esp]=0xcccccccc`、`[esp+4]=0x08048720` | PASS |
| ret2libc2 | `ret2libc2/ret2libc2` | 136 B | 二次 `gets` 参数 buf2；`pop ebx; ret` 平衡栈后进入 `system(buf2)` | PASS |

## 原生 Ubuntu/WSL2 复验（2026-12-17）

五条链随后在原生 Ubuntu/WSL2 内核上由学习者实际执行通过。环境：Windows Terminal 中的 Ubuntu WSL2 x86_64，运行归档原始 32 位 ELF；`ldd --version` 为 `Ubuntu GLIBC 2.43-2ubuntu2.7`，Python 3.14.4，`pwntools 4.15.1`。逐案例终端截图和转录结果见 [`evidence/native/`](evidence/native/)。

最终演示视频为三段式（共 4 分 22 秒）：前篇保留原归档/防护记录 12 页；中篇 10 页为结构化 ROP 日志回放；续篇 7 页为原生 WSL2 复验，直接嵌入 `evidence/native/` 中五张当次终端截图并说明 NX 对比，没有把结构化日志声称为原生录屏。

| 样本 | 原生启动方式 | 交互实测要点 | 子进程退出码 |
|---|---|---|---:|
| ret2text | 默认 | 交互 shell 执行 `echo HELLO_FROM_MY_RET2TEXT`、`pwd`、`whoami`、`exit`，返回标记、源码路径、`chenxin` | interactive EOF |
| ret2shellcode | **`setarch i386 -X`** | 同一份 116 B payload；标记、路径、`chenxin` 均返回 | `0` |
| ret2syscall | 默认 | `execve("/bin/sh", NULL, NULL)`；标记、路径、`chenxin` 均返回 | `0` |
| ret2libc1 | 默认，glibc 2.43 | 讲义第 47 页 124 B 布局直接成功；标记、路径、`chenxin` 返回后 `system` 返回到占位 `0xcccccccc` | `-11`（成功后） |
| ret2libc2 | 默认，glibc 2.43 | 第 54 页 `pop ebx; ret` 方案成功；标记紧接原提示问号、路径、`chenxin` 返回；之后返回占位 `0xdeadbeef` | `-11`（成功后） |

### ret2shellcode 的新内核差异

原生默认启动时，`/proc/<pid>/maps` 显示：

```text
0804a000-0804b000 rw-p   ret2shellcode   # buf2=0x0804a080，新内核对 .bss 强制 NX
[stack]           rwxp                   # 仅显式 GNU_STACK=RWE 的栈可执行
```

因此，默认直接返回 `buf2` 的诊断输出只有原程序两行提示，子进程 `exit code = -11`（SIGSEGV）。用 Linux 兼容 personality `setarch i386 -X`（`READ_IMPLIES_EXEC`）启动同一个未修改的目标后，映射变为：

```text
0804a000-0804b000 rwxp  ret2shellcode
[heap]            rwxp
[stack]           rwxp
```

此时**完全相同的 116 B payload** 原生成功，退出码 `0`。`exp_ret2shellcode.py` 因此用 `setarch i386 -X` 启动目标；这只是选择旧讲义对应的内核语义，没有改动 ELF 或 payload。`ret2libc1.py` 在主记录中仍采用讲义原始布局；`exp_ret2libc2.py` 默认采用 `pop ebx; ret` 方案。

## 文件

- `payloads.py`：纯标准库的地址常量与 payload 构造函数，是脚本和取证采集器的共同来源；直接运行可列出长度及 SHA-256。
- `exp_ret2text.py` … `exp_ret2libc2.py`：面向原生 Linux + pwntools 的交互利用脚本。脚本从 `reproduction` 的上一级定位原始 ELF。
- `capture_with_qiling.py`：报告第 16–25 页结构化日志与事件所用取证采集器。它在 Windows 主机用 Qiling 1.4.6 / Unicorn 2.1.4 用户态执行原始 i386 指令，并记录完整事件。
- `evidence/<case>/raw_output.txt`：guest 捕获到的原始字节（UTF-8 显示）；`raw_output.hex` 为同一内容的十六进制；`record.json` 含 payload、SHA-256、事件与环境适配说明。
- `evidence/summary.json`：五项 PASS 的汇总；`evidence/variants/`：课堂之外的额外对照（ret2libc1 多一个 `ret`、ret2libc2 direct 方案）。
- `evidence/native/native_summary.json` 与五张 `*_success.png`：原生复验的环境、观察结果、退出码和当次终端截图。

## 在原生 Linux 上运行利用脚本

需要 Python 3 和 pwntools。进入本目录后按需运行：

```bash
python3 payloads.py
python3 exp_ret2text.py
python3 exp_ret2shellcode.py
python3 exp_ret2syscall.py
python3 exp_ret2libc1.py                 # 讲义第 47 页原始布局
python3 exp_ret2libc1.py --extra-ret     # 附加对照：多放一个 ret
python3 exp_ret2libc2.py                 # 方案一 pop ebx; ret
python3 exp_ret2libc2.py --variant direct
```

取得交互后可键入 `id`、`pwd`、`exit` 等命令。原生运行使用系统自身的 32 位加载器与 libc；若主机未安装 32 位运行库或 pwntools，属于环境差异，应另行核对。

## 重新采集报告中的 Qiling 证据

报告与视频下篇的结构化终端日志采集自 Qiling 用户态环境；五条结论另有上述原生 WSL2 实测复验。重新运行 Qiling 采集需要 `qiling==1.4.6`，以及一份 Qiling 的 `x86_linux` rootfs（Ubuntu 18.04 i386 glibc 2.27 库），并在 guest `/bin/sh` 放置可运行的 dash i386。本次使用 Debian dash 0.5.8-2.10；第三方运行时未打入提交压缩包，原始捕获已全部附在 `evidence/`。

```powershell
$env:QILING_PATH = "<site-packages containing qiling, unicorn, capstone, ...>"
python capture_with_qiling.py --rootfs "<ascii path to x86_linux>" --out evidence
```

采集器只做了以下透明适配，未改动目标指令或 payload 字节：

1. **退出捕获**：Qiling 在 Windows 上处理 `exec` 子进程时调用 `os._exit`；采集器改为抛出内部异常以取回输出。
2. **ret2shellcode 页权限**：原 ELF 标记 `GNU_STACK=RWE` 且 NX disabled。x86 Linux 在此情形采用 `READ_IMPLIES_EXEC`，可读页可取指；采集器把 buf2 所在页 0x0804a000 设为 RWX，以匹配该有效的 guest 映射。
3. **ret2syscall 空 argv**：payload 按讲义设 ecx=0。Linux 接受 `execve(path, NULL, NULL)`；Qiling 加载器需要 argv[0]，故仅在该系统调用交接处放置一个 `{path, NULL}` 向量。

此外，首次 `ret2shellcode` 执行时如果未把 buf2 页设为可执行，Qiling 会报 `UC_ERR_FETCH_PROT`；这是模拟器的严格段权限与上述 Linux 语义差异，不是 payload 或目标地址错误。

每项 `record.json` 的 `checks` 与 `run_status` 给出机器可读结果。所有证据均采集自与归档目标 SHA-256 相同的文件。
