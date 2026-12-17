# UCAS-EX2A · 栈溢出与 ROP 利用复现

中国科学院大学《软件与系统安全》实验 2A ｜ 陈新

## 最终提交版：从五条基础链到八条原生 ROP

[最终报告 PDF（37 页）](docs/EX2A_report.pdf) · [Word 文档](docs/EX2A_report.docx) · [演示视频（4 分 54 秒）](docs/EX2A_play.mp4) · [复现源码与取证记录](reproduction/) · [基础五条结构化结果](reproduction/evidence/summary.json) · [基础原生截图](reproduction/evidence/native/) · [高阶加练 README 与证据](reproduction/advanced_rop/)

在原始归档复核、输入边界与防护实验的基础上，最终提交版新增对课堂给出的五个原始 32 位 ELF 的受控利用。原始目标文件的 SHA-256 执行前后不变；每条链取得交互后发送 `echo` 标记、`pwd` 与 `echo $((6*7))`，分别返回对应标记、`/` 与 `42`。

| 样本 | payload | 利用要点 | 结果 |
|---|---:|---|---|
| ret2text | 116 B | 返回至 `0x0804863a` 的 `mov [esp], "/bin/sh"; call system@plt` 序列 | PASS |
| ret2shellcode | 116 B | 自行编写 25 字节 `execve("/bin/sh", ...)` shellcode；`strncpy` 写入 buf2 后返回执行 | PASS |
| ret2syscall | 144 B | 静态程序中三组 pop gadget 设置 `eax=11, ebx=/bin/sh, ecx=edx=0`，随后 `int 0x80` | PASS |
| ret2libc1 | 124 B | 返回 `system@plt=0x08048460`，手工布置 `[esp]` 占位返回槽与 `[esp+4]=0x08048720` 参数 | PASS |
| ret2libc2 | 136 B | ROP 二次调用 `gets(0x0804a080)` 写入 `/bin/sh`，以 `pop ebx; ret` 平衡栈后进入 `system(buf2)` | PASS |

### 高阶加练：补齐 ret2libc3、64 位 ret2csu、SROP smallest

在五条基础链之外，又利用公开课程/CTF 练习题独立编写脚本并在原生 WSL2 上完成三项高阶利用：脚本不复制同学代码，三条均保留了当次真实终端截图。

| 高阶样本 | 关键机制 | 原生实测响应 | 退出状态 |
|---|---|---|---:|
| `ret2libc3`（32 位第 6 题） | `puts(puts_got)` 泄露真实 libc 地址 → 返回 `_start` 同一进程重开 → 二次溢出到 libc `system("/bin/sh")` | `HELLO_FROM_MY_RET2LIBC3`、源码路径、`chenxin` | shell 退出后占位地址 `-11` |
| `level5` ret2csu（64 位中级） | `0x40061a` 弹 6 寄存器 + `0x400600` `call [r12+rbx*8]`；三轮 `write` 泄露 → `read` 写 bss → `execve(bss+8,0,0)` | `HELLO_FROM_MY_RET2CSU`、源码路径、`chenxin` | `0` |
| `smallest` SROP（64 位高级） | 408 B 静态程序仅六条指令；3×`start` 与 1 字节改为 `start+3` 泄栈；两张 **304 B** `SigreturnFrame`、两次精确 **15 B** 触发 `rt_sigreturn`，第一次迁移栈并再读，第二次恢复 `rax=59,rdi="/bin/sh"` 执行 `execve` | `HELLO_FROM_MY_SROP`、源码路径、`chenxin` | `0` |

- 独立脚本：[exp_ret2libc3.py](reproduction/advanced_rop/exp_ret2libc3.py)、[exp_ret2csu.py](reproduction/advanced_rop/exp_ret2csu.py)、[exp_srop_smallest.py](reproduction/advanced_rop/exp_srop_smallest.py)；说明与逐项实测转录见[高阶加练 README](reproduction/advanced_rop/README.md)，原始终端截图在 [`reproduction/advanced_rop/evidence/`](reproduction/advanced_rop/evidence/)。
- **ret2libc3 实际地址**：泄露 `puts@got=0xf7d1df60`，减 libc `puts` 偏移 `0x7ef60` 得基址 `0xf7c9f000`（页对齐）；`system=0xf7cf2d20`、`/bin/sh=0xf7e6a167`。两次利用在同一进程中完成。
- **ret2csu 真实排错**：首版轮间只等 0.3 秒时第一轮泄露已正确但后续输出为空、进程被 `-9` 清理；定位为多轮 `read` 的管道时序竞争。改为每轮约 1 秒并用无缓冲时间戳日志逐轮断言重启横幅后稳定通过，payload 逻辑未改。
- **SROP 一次通过的关键**：先实测 `SigreturnFrame` 长 304 字节；`context.arch='amd64'` 在构造帧之前设置；`frame2.rdi = stack_addr + 0x10 + len(bytes(frame2)) = stack_addr + 0x140` 在最终序列化之前赋值；`b'/bin/sh\0'` 紧贴帧尾；两个触发串都是 `p64(0x4000be)+b'b'*7`，恰好 15 字节，使 `read` 返回值 `rax=15`。

- [利用脚本与 README](reproduction/README.md)：统一的 [payload 定义](reproduction/payloads.py)、五个 `exp_*.py`、取证采集器和逐案例原始记录。`ret2libc1` 多一个 `ret` 的对照布局与 `ret2libc2 direct` 方案也在同一环境下通过。
- **原生复验（2026-12-17）**：五条链随后由学习者在自己的 Windows Terminal / Ubuntu WSL2 原生内核上逐条实际执行通过。环境为 Ubuntu GLIBC 2.43-2ubuntu2.7、Python 3.14.4、pwntools 4.15.1。结果、启动方式、观察到的标记/路径/用户名、退出码及五张终端截图见[原生证据](reproduction/evidence/native/)与最终报告第 26 页；视频续篇 7 页直接使用这五张当次终端截图，并解释 `ret2shellcode` 的 NX 对比。
- **新内核上的 ret2shellcode**：默认启动时 `buf2` 所在页为 `rw-p`，返回 `0x0804a080` 会 `SIGSEGV(-11)`；用 `setarch i386 -X` 启用 `READ_IMPLIES_EXEC` 后该页变为 `rwxp`，**同一份 116 B payload 不改任何字节即原生成功，退出码 0**。脚本 `exp_ret2shellcode.py` 已采用该启动方式；另两条 libc 利用的原生退出码 `-11` 发生在 shell 已执行完命令并退出、`system` 返回到故意设置的占位地址之后。详见[复现说明](reproduction/README.md)。
- **结构化取证环境**：为保存逐指令/寄存器与栈事件，第 16–25 页日志另由 Windows 主机的 Qiling 1.4.6 / Unicorn 2.1.4 x86-32 用户态环境采集；guest 为 Ubuntu 18.04 i386 glibc 2.27 库和 Debian dash i386 0.5.8-2.10。原始 ELF 字节和 payload 未被适配改写；环境与三处适配见报告第 17 页。
- **完整范围**：原归档只提供五条基础链的 ELF，已全部原生完成并达到课程 4～5 种的要求。随后另取公开课程/CTF 练习题补齐 `ret2libc3`、64 位 `ret2csu` 与 SROP `smallest`；这三种题目文件不重复纳入本仓库，脚本运行时将对应 ELF 放在当前目录。报告第 10–14 页仍明确把早期 smallest 材料标为原汇报案例分析，而第 29–30 页是后来学习者在自己的环境独立构造并实际运行的结果，两处不混淆。
- 报告第 16–26 页记录基础五条链、原生复验及 NX 差异；第 **27–31 页**新增高阶 `ret2libc3`、`ret2csu`、SROP 的原理、六轮推演、实测输出与真实排错，总 **37 页**。演示视频共 **4 分 54 秒**：前篇保留原归档/防护 12 页；中篇 10 页为结构化 ROP 日志回放；续篇一 7 页为五条基础链的原生终端截图与 NX 对比；续篇二 4 页为高阶加练，含三条实际终端截图与结果总览。

## 输入边界与完整性测试

[防护研究 PDF](docs/defense/EX2A_defense.pdf) · [Word 文档](docs/defense/EX2A_defense.docx) · [实验视频节选（1 分 40 秒）](docs/defense/EX2A_defense.mp4) · [逐项测试结果](verification/results/matrix.csv) · [原始输出](verification/results/runs.json)

本次防护测试比较了四个程序处理边界输入的方式。105 组记录中有 72 组的退出码为 0，其中 8 组只回显了部分内容。完整性判定还需要逐字节核对输出。

| 资料 | 对应范围 |
|---|---|
| 防护研究 PDF 和 Word | 节选自课程报告的第 5–9 页，保留原章节编号，移除含个人信息的页眉。 |
| 实验视频节选 | 取自最终课程视频的前 1 分 40 秒，保留原防护日志画面编号 01–10。 |
| [历史公开报告](docs/archive/EX2A_report_public_15p.pdf) 与 [历史公开视频](docs/archive/EX2A_play_public_3m30.mp4) | 初次公开版报告共 15 页，视频长 3 分 30 秒；两份历史版本归档在 `docs/archive/`，下方时间表与进阶案例索引仍对应这份历史视频。 |

原始记录来自 Ubuntu / WSL2，防护补测环境为 Debian 13 x86_64。进阶案例基于已有汇报材料整理，单独列在报告第 10–14 页。

## 历史公开视频索引（3 分 30 秒）

归档的公开版共 42 个画面，每 5 秒切换一次。视频将原始终端截图与补测日志放在一起，遮挡了终端用户名、主机名和个人目录。画面中的附录图号对应报告。

| 时间 | 内容 |
|---|---|
| 00:00–01:10 | 原始环境、两个样本的栈权限和输入边界对照 |
| 01:10–01:55 | 静态与动态链接、普通运行记录及独立系统调用观察 |
| 01:55–02:30 | 函数调用链、数组容量边界和早期提交记录 |
| 02:30–03:10 | 文件校验、补测结果、首轮误判与 105 组测试统计 |
| 03:10–03:30 | SROP 案例记录摘要与资料索引 |

## 进阶案例的证据

[SROP 专题目录](SROP/) · [五页案例分析](SROP/SROP_case.pdf) · [证据索引](SROP/evidence.csv) · [防护讨论](SROP/defense.md)

根据《基于栈溢出的 SROP 原理分析与验证》（2026 年 12 月，文件顺序第 15–16 张），较早尝试在首次目录请求后中止，后续记录显示目录、用户身份与短文本三项连续响应。报告据此分析交互是否成功。归档中的 105 组防护测试不包含该案例，本次未重新执行该案例。

## 输入测试的主要发现

只看退出码会漏掉截断。对 100 个 A，nx_demo 返回 0，却只回显 99 个 A。新增的 strict_line 在达到 99 字节后继续检查记录是否结束，对相同的 100 字节输入返回 1。

| 独立程序 | 测试数 | 完整回显 | 明确拒绝 | 不完整回显且返回 0 |
|---|---:|---:|---:|---:|
| [stack_demo](advanced/defense/stack_demo.c) | 15 | 5 | 10 | 0 |
| [safe_input](ret2text/defense/safe_input.c) | 30 | 17 | 13 | 0 |
| [nx_demo](ret2shellcode/defense/nx_demo.c) | 30 | 21 | 1 | 8 |
| [strict_line](verification/strict_line.c) | 30 | 21 | 9 | 0 |
| 合计 | 105 | 64 | 33 | 8 |

每个程序都测了 11 种 ASCII 长度和 4 种 UTF-8 长度。stack_demo 只用命令行参数，另外三个程序分别比较带换行和直接读到文件结束的情况。测试不覆盖任意字节流、多行输入或所有编码组合。

## 在本地复核

在 Linux 的仓库根目录使用 Python 3.10 或更高版本及 GCC。本次使用 Python 3.12.16 和 GCC 14.2.0。两条命令均不执行仓库内已有的二进制文件。

```sh
python3 verification/audit.py
python3 verification/check.py
```

1. 第一条命令核对 55 份原始文本、五个样本的 SHA-256 和保存的退出状态。原始记录的校验清单为 [records.sha256](verification/results/records.sha256)。
2. 第二条在临时目录编译四个防护程序，更新 [环境和源码校验值](verification/results/environment.json)、[结果表](verification/results/matrix.csv) 和 [标准输出及错误输出](verification/results/runs.json)。如需逐项比较，请先备份这三个文件。
3. 输出中的 FULL 表示完整回显，REJECT 表示拒绝，PARTIAL 表示回显与输入不一致。预期包含 nx_demo 的 8 次截断。因此 105/105 表示行为与预测一致，不能解释为全部输入均安全。

[首轮判定](verification/logs/initial.log) 把 safe_input 的完成提示计入回显，导致 17 组误判。[最终判定](verification/logs/final.log) 去除了固定提示。两份记录都保留供复查，详见报告第 9 页。

## 原始证据

| 目录 | 文本记录数 | 内容 |
|---|---:|---|
| [ret2text](ret2text/evidence/) | 14 | ELF 与独立安全输入测试 |
| [ret2shellcode](ret2shellcode/evidence/) | 10 | 栈权限与 NX 对照 |
| [ret2syscall](ret2syscall/evidence/) | 8 | 静态链接样本与独立系统调用观察 |
| [ret2libc1](ret2libc1/evidence/) | 9 | 动态链接和共享库记录 |
| [ret2libc2](ret2libc2/evidence/) | 7 | 动态段与普通运行记录 |
| [advanced](advanced/evidence/) | 7 | 独立程序的正常调用链与输入边界 |

[原始记录检查日志](verification/logs/audit.log) 仅确认随附文件和记录匹配。历史公开视频采用原始截图与日志回放，最后 20 秒依据原汇报材料整理；最终提交视频为原有 12 页内容加上新增 ROP 实测下篇。
