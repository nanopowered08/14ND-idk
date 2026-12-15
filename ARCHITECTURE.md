# 14nd / b(a)s(e)d — Architecture

Run Darwin (iOS) userland on Android/Linux **without modifying the device or the binaries on disk**:
no root, no custom kernel, no patched files. Guest code runs natively on the CPU in the emulator's own
process; only its system calls and a few special instructions are intercepted and translated.

Three parts, documented separately:

| Part | What it is | Doc |
|---|---|---|
| **core** | arch-neutral: tables, translation policy, modules, tracing, filesystem, Mach IPC logic | this file |
| **arm64** | the main target. Everything specific to Darwin arm64 guests | [docs/ARM64.md](docs/ARM64.md) |
| **arm32** | a later branch for 32-bit (armv7) apps. Not started; has a hard feasibility gate | [docs/ARM32.md](docs/ARM32.md) |

> Status: milestone 4. Static test binaries work on a real phone. Apple's `dyld` from an iOS 15 rootfs
> starts executing and makes its first Mach traps and BSD syscalls. Nothing near a booting iOS yet.

## 1. Goals and non-goals

Goals
- Native-speed guest execution (no CPU emulation); only syscalls cost extra.
- A **small core** that knows nothing about Mach or about register layouts; everything else is a module.
- Stock Android: seccomp + signals + in-memory patching only.
- arm64 first. The core must not assume 64-bit so the arm32 branch can reuse it.

Non-goals (for now)
- arm64e (pointer-authenticated) binaries. The loader prefers the plain arm64 slice of fat files.
- Running as root. Translated syscalls act with the emulator's privileges; run unprivileged on a *copy*
  of the rootfs.
- threads, guest signals, `fork`, `exec` (unimplemented).

## 2. Layering

```
 ┌───────────────────────────────────────────────────────────────┐
 │ core (arch-neutral)                                            │
 │   BSD / Mach tables · dispatch policy · errno & flag translation│
 │   modules (fs, mach ipc, vm, ...) · tracing · strict mode      │
 ├───────────────────────────────┬───────────────────────────────┤
 │ arch/arm64  (main target)     │ arch/arm32  (branch, later)    │
 │   trap capture & result       │   same job, different ABI      │
 │   Mach-O loader structs       │                                │
 │   TLS patching, entry jump    │                                │
 │   comm page, rawsys, seccomp  │                                │
 └───────────────────────────────┴───────────────────────────────┘
```

A host process is either AArch64 or AArch32, so the two ABIs are **two executables built from the same
core**: `bsed` (aarch64) and, later, `bsed32` (armv7). They never share a process.

### What lives where
| Concern | core | arch |
|---|---|---|
| syscall / Mach trap tables, registration API | ✔ | |
| Linux↔Darwin errno, flag and struct translation | ✔ | per-ABI structs only |
| module code (fs path mapping, port namespace, vm) | ✔ | ABI-specific layouts in `mods/<abi>/` |
| tracing, strict mode, crash report format | ✔ | register access for the report |
| how a trap is detected and its args read | | ✔ |
| how a result / error flag is written back | | ✔ |
| Mach-O segment structs, entry point, initial stack | | ✔ |
| TLS register patching | | ✔ |
| comm page, seccomp arch, `rawsys` asm | | ✔ |

## 3. Core responsibilities

- **Tables.** `bsd_register(nr, &sysent)` and `mach_register(trap, fn)`. Static arrays filled at startup;
  no lookups on the hot path. A BSD entry is either a pure passthrough (`linux_nr > 0`, no handler) or a handler.
- **Conventions.** Handlers return `>= 0` or `-darwin_errno`. The core translates Linux errors from
  passthrough calls with `lin2darwin()`. The arch layer decides how that is written to registers.
- **Rules for code running inside the trap handler.** Never call libc functions that issue syscalls: a
  syscall outside the `rawsys` page is itself trapped, which inside the handler is a *nested* trap
  (detected, reported, exit code 99). Use `rawsys()` for every real syscall.
- **Tracing** (`-t`, `-tt`), **strict mode** (`-s`: stop at the first unimplemented call), **crash report**
  for guest `SIGSEGV/SIGBUS/SIGILL/SIGTRAP`.
- **Modules** hang private state off `struct task.mods[]` and own all semantics. The core owns number
  dispatch, translation and diagnostics.

## 4. The arch interface (target design)

The current code is not split yet (see §5). This is the boundary the split will introduce:

```c
struct trap {                 /* arch-neutral view of one guest trap */
    enum { T_BSD, T_MACH, T_MACHDEP, T_TLS_READ } cls;
    int64_t  num;             /* sign/class already resolved by the arch layer */
    uint64_t a[8];            /* args, zero-extended; 64-bit args on arm32 already reassembled */
    uint64_t pc;
    int      tls_reg;         /* T_TLS_READ: destination register */
};
struct arch_ops {
    int   (*install_trap)(struct task *);                     /* seccomp + signal handlers */
    void  (*result)(void *ctx, int64_t r, int is_error);      /* write r0/x0 (+ carry flag) */
    int   (*macho_load)(const char *, uint64_t slide, struct image *);
    int   (*commpage_init)(void);
    void  (*enter)(uint64_t entry, uint64_t sp) __attribute__((noreturn));
};
```
Guest pointers are `uint64_t` in the core and narrowed by the arch layer; modules that touch guest
memory use one accessor so a 32-bit build compiles the same code.

## 5. Repository layout

Current (milestone 4, flat, untouched on purpose):
```
b(a)s(e)d/
  include/bsed.h
  core/    main.c  macho.c  commpage.c  dispatch.c
  mods/    bsd_basic.c  bsd_fs.c  mach_basic.c  shared_region.c
tests/     mkhello.c  mktls.c
```
Target:
```
b(a)s(e)d/
  include/  bsed.h  arch.h
  core/     main.c  tables.c  policy.c  trace.c
  arch/
    arm64/  trap.c  rawsys.S  macho64.c  commpage.c  tls.c  entry.c
    arm32/  (empty until the branch starts)
  mods/
    common/ fs  mach_ipc  vm  ...
    arm64/  ABI-specific struct layouts
    arm32/
docs/       ARM64.md  ARM32.md
```
The split is deliberately **not** applied yet. Moving files while the milestone 4 debug loop is still
running would mix a refactor with new failures; do it once milestone 4/5 run clean on a device.

## 6. Milestones (arm64 track)

| # | What | State |
|---|---|---|
| 1 | Static Mach-O: `write` + `exit` through the seccomp trap | passes on device |
| 2 | TLS via in-memory `mrs` patching | passes on device |
| 3 | Load dyld + main exe, kernel-style stack, comm page | dyld executes |
| 4 | Basic Mach traps, `thread_selfid`, machdep trap, strict mode | built; run pending |
| 5 | Filesystem module: guest paths → rootfs prefix (`open`, `stat`, `fstat64`, `fcntl`, ...) | built; run pending |
| 6 | Shared region / dyld shared cache mapping (`shared_region_check_np`, `map_and_slide`) | built; run pending (dyld already reads the cache header and registers its signature) |
| 7 | `mach_msg` + real port namespace (in-process first) | planned |
| 8 | `sysctl`, `proc_info`, `getentropy`, ... as dyld/libSystem ask for them | planned |
| 9 | Split into core / arch / mods per §5 | after 4–5 are stable |
| 10 | launchd | far |

The arm32 track starts only after its feasibility gate passes (see docs/ARM32.md).

## 7. Diagnostics

| Flag | Effect |
|---|---|
| `-t` | log every trap before and after dispatch, loader summary, jump target |
| `-tt` | also log patched TLS reads |
| `-s` | stop at the first unimplemented BSD/Mach trap (exit code 98) |
| `--info FILE` | dump a Mach-O's load commands (no `otool` on Android) |
| *(automatic)* | guest crash signals print pc, fault address, lr, sp, x0, x16 and exit `128+sig` |

`sudo` strips environment variables; use `sudo env VAR=... ./out/bsed ...` or flags.

## 8. Known problems and open questions (arch-neutral)

- **Filesystem:** `mods/bsd_fs.c` prefixes absolute guest paths with `BSED_ROOT` (except `/dev`), translates open flags and
  the 144-byte Darwin `stat64`, and virtualizes `F_GETPATH`. Still open: `..` and symlinks that escape the root, `*at` calls
  with real directory fds, `getdirentries64`, `getattrlist`.
- **dyld shared cache:** iOS 15 system libraries live in one cache file (`/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64`)
  that the kernel normally maps through the shared region. `mods/shared_region.c` now does that mapping itself; whether the
  cache then works (symbol lookups, `__DATA_CONST`, dlopen of cached paths) is unproven.
- **Mach IPC:** shared state (port namespace; `fork` copies it, `exec` resets it, exceptions arrive as Mach
  messages). In-process first; a broker only when cross-process ports are needed.
- **Performance:** every syscall and TLS read is a signal round trip. Options later: patching `svc` sites,
  TLS stubs.
- **Threads, signals, fork/exec:** none exist. The single global `task` and TLS value must become
  per-thread/per-process.
- **Android's own seccomp filter** applies to app processes (Termux) and is evaluated alongside ours; a root
  shell has no such filter, which can hide differences.
- **Security:** never run untrusted guests as root.

## 9. Why not just...

- **Recompile iOS?** Only XNU and a few userland pieces are open source; most of libSystem and the shared
  cache contents are not.
- **Reuse Darling?** Worth studying (its `darlingserver` is the closest thing to our future Mach IPC module),
  but this project's constraint is stock Android with a tiny core and optional modules.
- **ptrace instead of seccomp?** Slower and more often blocked on Android. Fallback only.
- **Reference material:** XNU is used to confirm numbers, layouts and behavior (currently xnu-8019.61.5 for
  iOS 15). Write our own implementations rather than copying its code (APSL).
