# 14nd

Run iOS (Darwin arm64) userland on Android/Linux without modifying the device or the binaries on disk.

## b(a)s(e)d
- **core**: Mach-O loader, seccomp `SIGSYS` trap, dispatch. Maps BSD syscall numbers to Linux and translates errno/flags/structs. Knows nothing about Mach.
- **mods**: optional pieces registered at startup (`bsd_register`). Mach IPC, Mach VM, psynch, etc. live here.

Interception: every guest `svc #0x80` is trapped by seccomp; only `rawsys` (one page) may issue real syscalls.

## Status
Milestone 1: static arm64 Mach-O that does write + exit.
TODO: TPIDRRO_EL0 (TLS) handling, Mach trap table, mach_ipc module, dyld.

## Build
`./build.sh`, then `BSED_TRACE=1 ./out/bsed out/hello.macho`
