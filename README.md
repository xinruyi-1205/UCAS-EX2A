# UCAS-EX2A · 栈溢出与 ROP 利用复现

中国科学院大学《软件与系统安全》实验 2A ｜ 陈新

## 最终提交版：五条 ROP 利用复现

[最终报告 PDF（32 页）](docs/EX2A_report.pdf) · [Word 文档](docs/EX2A_report.docx) · [演示视频（4 分 22 秒）](docs/EX2A_play.mp4) · [复现源码与取证记录](reproduction/) · [结构化结果总表](reproduction/evidence/summary.json) · [原生复验截图与转录](reproduction/evidence/native/)

在原始归档复核、输入边界与防护实验的基础上，最终提交版新增对课堂给出的五个原始 32 位 ELF 的受控利用。原始目标文件的 SHA-256 执行前后不变；每条链取得交互后发送 `echo` 标记、`pwd` 与 `echo $((6*7))`，分别返回对应标记、`/` 与 `42`。

| 样本 | payload | 利用要点 | 结果 |
|---|---:|---|---|
| ret2text | 116 B | 返回至 `0x0804863a` 的 `mov [esp], "/bin/sh"; call system@plt` 序列 | PASS |
| ret2shellcode | 116 B | 自行编写 25 字节 `execve("/bin/sh", ...)` shellcode；`strncpy` 写入 buf2 后返回执行 | PASS |
| ret2syscall | 144 B | 静态程序中三组 pop gadget 设置 `eax=11, ebx=/bin/sh, ecx=edx=0`，随后 `int 0x80` | PASS |
| ret2libc1 | 124 B | 返回 `system@plt=0x08048460`，手工布置 `[esp]` 占位返回槽与 `[esp+4]=0x08048720` 参数 | PASS |
| ret2libc2 | 136 B | ROP 二次调用 `gets(0x0804a080)` 写入 `/bin/sh`，以 `pop ebx; ret` 平衡栈后进入 `system(buf2)` | PASS |

- [利用脚本与 README](reproduction/README.md)：统一的 [payload 定义](reproduction/payloads.py)、五个 `exp_*.py`、取证采集器和逐案例原始记录。`ret2libc1` 多一个 `ret` 的对照布局与 `ret2libc2 direct` 方案也在同一环境下通过。
- **原生复验（2026-12-17）**：五条链随后由学习者在自己的 Windows Terminal / Ubuntu WSL2 原生内核上逐条实际执行通过。环境为 Ubuntu GLIBC 2.43-2ubuntu2.7、Python 3.14.4、pwntools 4.15.1。结果、启动方式、观察到的标记/路径/用户名、退出码及五张终端截图见[原生证据](reproduction/evidence/native/)与最终报告第 26 页；视频续篇 7 页直接使用这五张当次终端截图，并解释 `ret2shellcode` 的 NX 对比。
- **新内核上的 ret2shellcode**：默认启动时 `buf2` 所在页为 `rw-p`，返回 `0x0804a080` 会 `SIGSEGV(-11)`；用 `setarch i386 -X` 启用 `READ_IMPLIES_EXEC` 后该页变为 `rwxp`，**同一份 116 B payload 不改任何字节即原生成功，退出码 0**。脚本 `exp_ret2shellcode.py` 已采用该启动方式；另两条 libc 利用的原生退出码 `-11` 发生在 shell 已执行完命令并退出、`system` 返回到故意设置的占位地址之后。详见[复现说明](reproduction/README.md)。
- **结构化取证环境**：为保存逐指令/寄存器与栈事件，第 16–25 页日志另由 Windows 主机的 Qiling 1.4.6 / Unicorn 2.1.4 x86-32 用户态环境采集；guest 为 Ubuntu 18.04 i386 glibc 2.27 库和 Debian dash i386 0.5.8-2.10。原始 ELF 字节和 payload 未被适配改写；环境与三处适配见报告第 17 页。
- **范围**：归档提供了前五种利用的样本，已完成并达到课程 4～5 种的要求；`ret2libc3` 所需的独立 ELF 与配套 `libc.so.6` 未随归档提供，没有计入。smallest 的 SROP 仍作为对已有汇报材料的案例分析，不并入这五条原始 ELF 的实测。
- 报告第 16–25 页逐条记录利用思路、覆盖布局、寄存器/栈状态、交互响应及适用条件，第 26 页汇总原生复验。演示视频共 **4 分 22 秒**：前篇保留原有归档/防护 12 页，结构化的 ROP 日志回放中篇 10 页，原生 WSL2 复验实际终端截图续篇 7 页。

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
