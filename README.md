# 14nd

Run iOS (Darwin arm64) userland on Android/Linux without modifying the device or the binaries on disk.

## b(a)s(e)d
- **core**: Mach-O loader, seccomp `SIGSYS` trap, dispatch. Maps BSD syscall numbers to Linux and translates errno/flags/structs. Knows nothing about Mach.
- **mods**: optional pieces registered at startup (`bsd_register`). Mach IPC, Mach VM, psynch, etc. live here.

Why b(a)s(e)d?
Because Linux is based and we need iOS to run on it

Interception: every guest `svc #0x80` is trapped by seccomp; only `rawsys` (one page) may issue real syscalls.

## Status
Milestone 6: We're getting somewhere.. ps is our first test subject

## Build
`./build.sh`, then `BSED_TRACE=1 ./out/bsed out/hello.macho`
