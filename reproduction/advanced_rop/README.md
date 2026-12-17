# 高阶 ROP 原生复现：ret2libc3 · ret2csu · SROP smallest

本目录是对基础五条链的进阶补充。三道题均在原生 Ubuntu/WSL2 上由学习者实际运行通过；每条的利用脚本由学习过程独立编写，没有复制同学的利用代码。题目 ELF 属于课程/CTF 练习材料，不重复打入本目录；运行脚本时请将对应题目放在当前工作目录。

| 样本 | 类型 | 独立完成内容 | 原生结果 | 脚本 |
|---|---|---|---|---|
| `ret2libc3` | 32 位基础第 6 题 | `puts(puts_got)` 泄露真实地址，返回 `_start` 同一进程二次溢出调用 `system("/bin/sh")` | 返回 `HELLO_FROM_MY_RET2LIBC3`、源码目录、`chenxin`；退出后占位地址崩溃 `-11` | [exp_ret2libc3.py](exp_ret2libc3.py) |
| `level5` ret2csu | 64 位中级 | `0x40061a` 弹 6 个寄存器 + `0x400600` `call [r12+rbx*8]`；三轮分别 `write` 泄露、`read` 写 bss、调用 `execve(bss+8,0,0)` | 返回 `HELLO_FROM_MY_RET2CSU`、源码目录、`chenxin`；退出码 `0` | [exp_ret2csu.py](exp_ret2csu.py) |
| `smallest` SROP | 64 位高级 | 六轮：预埋 3×`start`、1 字节改 `start+3` 泄露栈、布置 frame1 栈迁移并再读、15 B 首次 `rt_sigreturn`、布置 frame2+尾随 `/bin/sh`、15 B 第二次 `rt_sigreturn`→`execve` | 返回 `HELLO_FROM_MY_SROP`、源码目录、`chenxin`；退出码 `0` | [exp_srop_smallest.py](exp_srop_smallest.py) |

原生环境：Windows Terminal 中的 Ubuntu/WSL2 x86_64，glibc 2.43，Python 3.14.4，pwntools 4.15.1。原始终端截图与可机读转录见 [evidence/](evidence/)。最终演示视频为四篇式（共 **4 分 54 秒**），最后的“续篇二 · 高阶加练”共 4 页：一页三条通过总览，随后三页直接展示本目录保存的三张真实终端截图；前两篇和基础原生复验续篇保留历史记录并明确区分。

## ret2libc3 两阶段

`ret2libc3` 不再导入 `system`，也没有 `/bin/sh`；利用分两阶段，且必须运行在**同一进程**，否则 ASLR 改变后泄露的地址失效。

1. 第一次溢出 `112×A + puts@plt + _start + puts@got`，让 `puts` 把 GOT 中的真实 libc 地址按原始字节打印出来；返回 `_start` 重开程序。
2. `libc_base = leaked_puts - libc.symbols['puts']`，校验基址页对齐；`system = libc_base + system偏移`，`binsh = libc_base + "/bin/sh"偏移`。
3. 第二次溢出 `112×A + system + 0xdeadbeef + binsh`。本机观测：`puts` GOT 泄露 `0xf7d1df60`，减去 `0x7ef60` 得到基址 `0xf7c9f000`（页对齐）；`system=0xf7cf2d20`，`/bin/sh=0xf7e6a167`。shell 退出后返回占位值触发 `-11`，是任务完成后的预期崩溃。

## ret2csu：64 位通用调用器

`vulnerable_function` 调用 `read(0, rbp-0x80, 0x200)`，所以 128 字节填充、8 字节假 `rbp` 后覆盖返回地址。二进制虽为 64 位动态程序，却仍包含 `__libc_csu_init` 的两段代码：

```asm
0x40061a: pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret
0x400600: mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12+rbx*8]
          add rbx,1; cmp rbx,rbp; jne 0x400600
          add rsp,8; pop rbx..r15; ret
```

令 `rbx=0, rbp=1` 时只调用 `[r12]` 一次；`r15→rdi, r14→rsi, r13→rdx`。调用结束的 `add rsp,8` 与六次 pop 共需 56 字节（`b'a'*0x38`）填充，最后才是下一跳地址。

- 第 1 轮 `r12=write_got, r13=8, r14=write_got, r15=1`：`write(1, write_got, 8)`，收回 8 字节真实 libc `write` 地址，基址页对齐。
- 第 2 轮 `r12=read_got, r13=16, r14=bss, r15=0`：`read(0,bss,16)`，等此轮 ROP 已进入 CSU 的 `read` 后再送 `p64(execve_addr)+b"/bin/sh\x00"`。
- 第 3 轮 `r12=bss, r13=0, r14=0, r15=bss+8`：`call [bss]` 即 `execve(bss+8,NULL,NULL)`。

**真实排错**：第一次脚本在每轮之间只等 `0.3 s`，前两轮逻辑已经正确（泄露地址页对齐），但后续输出为空、进程被 `-9` 清理。原因是多轮 `read` 的管道时序竞争：下一轮数据发得太早会被上一轮 `read` 一起吞掉。把发送节奏改为每轮 `1 s`，并逐轮检查 `Hello, World\n` 重启横幅与日志时间戳后，三轮全部通过，`execve` 后退出码 `0`。这不是复制代码能得到的经验。

## SROP smallest：六轮独立构造

`smallest` 是 408 字节、64 位静态 stripped ELF，整个 `.text` 只有 17 字节、六条指令：

```asm
0x4000b0: xor rax,rax
0x4000b3: mov edx,0x400
0x4000b8: mov rsi,rsp
0x4000bb: mov rdi,rax
0x4000be: syscall
0x4000c0: ret
```

`read(0,rsp,0x400)` 把输入直接写入当前栈顶；返回值 `rax` 是实际读到的字节数，紧接着 `syscall;ret`。没有 pop gadget、没有 libc、没有 csu，但可借 `rax=15` 执行 `rt_sigreturn`，让内核从伪造的信号帧一次恢复全部寄存器。本机 `SigreturnFrame` 长度为 **304 字节（0x130）**。

| 轮次 | 发送内容 | 长度 | 寄存器/控制流效果 |
|---:|---|---:|---|
| 1 | `p64(start)*3` | 24 B | `ret` 弹出第一个 start 回 `0x4000b0`；`rsp=S0+8`，留下第二、三个 start；不覆盖 `S0+24` 处的原始 `envp[0]` 栈指针 |
| 2 | `b'\xb3'` | 1 B | 只改 `S0+8` 处地址最低字节：`0x4000b0→0x4000b3`，跳过清零使 `rax=1`；于是 `write(rax=1, rsp=S0+16, 0x400)` 泄露栈；写完后 `ret` 弹出 `S0+16` 的第三个 start 回程序开头 |
| 3 | `p64(start)+b'a'*8+frame1` | 320 B | 从 `S0+24` 写入；本轮 `ret` 回 start 等下一轮。`frame1` 设置 `rax=0(SYS_read), rdi=0, rsi=stack_addr, rdx=0x400, rsp=stack_addr, rip=0x4000be` |
| 4 | `p64(syscall_ret)+b'b'*7` | 15 B | 从 `S0+32` 写入；`rax=15`，`ret` 到 `0x4000be`，`rsp=S0+40` 正对 frame1。首次 `rt_sigreturn` 恢复 `frame1`，随后在 `0x4000be` 执行 `read(0,stack_addr,0x400)`，完成栈迁移 |
| 5 | `p64(start)+b'b'*8+bytes(frame2)+b'/bin/sh\0'` | 328 B | 写到新栈 `stack_addr`；`read` 返回328，`ret` 回 start 清空 rax 并再次 `read(0,stack_addr+8,0x400)`。`frame2` 设 `rax=59(SYS_execve), rdi=binsh_addr, rsi=rdx=0, rip=0x4000be` |
| 6 | 再发 `p64(syscall_ret)+b'b'*7` | 15 B | 从 `stack_addr+8` 写入；`rax=15`，`ret` 到 syscall，`rsp=stack_addr+0x10` 正对 frame2，第二次 `rt_sigreturn` 恢复 execve 现场，执行 `execve("/bin/sh",NULL,NULL)` |

关键工程细节（本次一次通过前先理解，而不是踩坑后照抄）：

1. `context.arch='amd64'` 必须在 `SigreturnFrame()` 之前设置；本次实际序列化长度为 **304**，不是旧资料的 248。
2. `"/bin/sh\0"` 紧贴 `frame2` 尾部，落点 `stack_addr + 0x10 + len(bytes(frame2))`。本次 `stack_addr+0x140`，且 `rdi` 是在最终 `bytes(frame2)` 之前用动态公式赋值；若先快照再改 `rdi`，发出的字节仍是旧值。
3. 触发串恰为 15 字节：`p64(syscall_ret)` 8 字节负责 `ret` 与 `rax=15`，后 7 字节覆盖帧首 `uc_flags` 的可忽略字段。
4. 每轮之间留出 `1 s`，并用 `-u`/`flush=True` 将阶段日志写入文件，避免管道粘包和输出缓冲丢失证据。

本次实际日志：`received leak len=1024`，`frame1 len=304`，`frame2 len=304 binsh_addr=stack_addr+0x140`，`payload5 len=328`，最终捕获 `HELLO_FROM_MY_SROP`、`/home/chenxin/ex2a-more/srop`、`chenxin`，子进程退出码 **0**。原始终端截图见 [evidence/srop_success.png](evidence/srop_success.png)。
