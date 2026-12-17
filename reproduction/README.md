# 实验 2A · ROP 利用复现

本目录是报告第 16–25 页对应的源码与原始取证记录。五个目标均为归档内未修改的 32 位 ELF；执行前后 SHA-256 一致。

| 样本 | 原始相对路径 | payload | 关键观察 | 结果 |
|---|---|---:|---|---|
| ret2text | `ret2text/ret2text` | 116 B | 命中 0x0804863a 的 `mov [esp], "/bin/sh"`，进入 `system@plt` | PASS |
| ret2shellcode | `ret2shellcode/ret2shellcode` | 116 B | `strncpy` 后 buf2 为 25 字节 shellcode，返回后 EIP=0x0804a080 | PASS |
| ret2syscall | `ret2syscall/rop` | 144 B | `int 0x80` 时 eax=11、ebx=`/bin/sh`、ecx=edx=0 | PASS |
| ret2libc1 | `ret2libc1/ret2libc1` | 124 B | `system@plt` 入口 `[esp]=0xcccccccc`、`[esp+4]=0x08048720` | PASS |
| ret2libc2 | `ret2libc2/ret2libc2` | 136 B | 二次 `gets` 参数 buf2；`pop ebx; ret` 平衡栈后进入 `system(buf2)` | PASS |

## 文件

- `payloads.py`：纯标准库的地址常量与 payload 构造函数，是脚本和取证采集器的共同来源；直接运行可列出长度及 SHA-256。
- `exp_ret2text.py` … `exp_ret2libc2.py`：面向原生 Linux + pwntools 的交互利用脚本。脚本从 `reproduction` 的上一级定位原始 ELF。
- `capture_with_qiling.py`：报告日志所用取证采集器。它在 Windows 主机用 Qiling 1.4.6 / Unicorn 2.1.4 用户态执行原始 i386 指令，并记录完整事件。
- `evidence/<case>/raw_output.txt`：guest 捕获到的原始字节（UTF-8 显示）；`raw_output.hex` 为同一内容的十六进制；`record.json` 含 payload、SHA-256、事件与环境适配说明。
- `evidence/summary.json`：五项 PASS 的汇总；`evidence/variants/`：课堂之外的额外对照（ret2libc1 多一个 `ret`、ret2libc2 direct 方案）。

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

报告与视频下篇的终端日志采集自本次 Windows 主机上的 Qiling 用户态模拟环境。复跑需要 `qiling==1.4.6`，以及一份 Qiling 的 `x86_linux` rootfs（Ubuntu 18.04 i386 glibc 2.27 库），并在 guest `/bin/sh` 放置可运行的 dash i386。本次使用 Debian dash 0.5.8-2.10；第三方运行时未打入提交压缩包，原始捕获已全部附在 `evidence/`。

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
