# arm32 (armv7) — branch, not started

A later branch for 32-bit Darwin apps. **arm64 is the main target**; nothing here is implemented. This
document records what differs and what must be true before any work starts. Facts marked *(xnu-8019.61.5)*
were checked against that XNU source; everything else is a plan or an unverified note.

## Hard feasibility gate (check before writing code)

1. **The CPU must run AArch32 at EL0.** Many recent Android SoCs dropped it. Quick check on the device:
   `getprop ro.product.cpu.abilist` — if `armeabi-v7a` is missing, stop.
2. **A 32-bit host process is required.** A process is either AArch64 or AArch32, so the guest cannot run
   inside the 64-bit `bsed`. We need a separate static armv7 executable `bsed32` built from the same core.
3. **The app sandbox must be able to exec it.** Static linking avoids needing a 32-bit dynamic linker.
4. **The rootfs must contain armv7 userland.** iOS 11 dropped 32-bit apps, so an iOS 15 rootfs cannot run them;
   it needs an iOS 10.3.3-or-earlier rootfs (dyld, libSystem, ... all armv7). The iOS 15 SE rootfs we use for
   arm64 is no help here.

If any of these fail, the branch is dead on that device.

## What differs from arm64

| Area | arm64 | arm32 |
|---|---|---|
| Mach-O | `MH_MAGIC_64` `0xfeedfacf`, `LC_SEGMENT_64` | `MH_MAGIC` `0xfeedface`, `LC_SEGMENT`, 32-bit fields; `CPU_TYPE_ARM` = 12, subtypes v7 = 9, v7s = 11, v7k = 12 *(osfmk/mach/machine.h)* |
| Syscall number register | `x16` | `r12` *(libsyscall/custom/SYS.h: `mov r12, #num; swi #SWI_SYSCALL`)* |
| Trap instruction | `svc #0x80` | `swi #0x80` (same encoding) |
| Mach traps | negative in `x16` | negative in `r12` |
| Error convention | carry flag, `x0 = errno` | carry flag (`PSR_CF`) in `cpsr`, `r0 = errno` *(bsd/dev/arm/systemcalls.c)* |
| Machdep call | `x16 = 0x80000000`, `x3` = call | `r12 = 0x80000000`, `r3` = call; set cthread = 2 (from an old Libc stub; same `platform_syscall` table) |
| TLS register | `tpidrro_el0` | `TPIDRURO`: `mrc p15, 0, rN, c13, c0, 3` *(osfmk/arm/machdep_call.c)* |
| Page size | 16K | 4K |
| Comm page | `0xFFFFFC000` | 32-bit address `_COMM_PAGE32_BASE_ADDRESS` (value not looked up yet) |
| 64-bit syscall args | one register | register pairs; XNU packs them in `bsd/dev/arm/munge.c`, handlers need the same treatment |
| Guest pointers | 64-bit | 32-bit; guest and emulator share one 32-bit address space |

## Changes the core must accept

- No 64-bit assumptions in core or modules: guest pointers go through one accessor; `a[]` carries reassembled
  64-bit values so handlers do not care about the ABI.
- Struct layouts that differ per ABI (`stat`, `timeval`, `mach_msg` headers, ...) live in `mods/arm32/`.
- Two builds from one source tree: `bsed` (aarch64) and `bsed32` (armv7, static).

## The hard part: TLS patching in Thumb-2

Most iOS armv7 code is Thumb-2. The `mrc` is a 32-bit Thumb instruction (halfwords `0xEE1D`, `0xRF70`, `R` = dest
register). Replacing it needs a 16-bit `svc #imm` plus a 16-bit `nop`, and the handler must tell Thumb from ARM
state (`cpsr.T`) to decode `pc - 2` instead of `pc - 4`. More importantly, **Thumb code cannot be scanned
linearly**: literal pools and mixed ARM/Thumb make instruction boundaries ambiguous. A safe patcher needs
`LC_FUNCTION_STARTS` / `LC_DATA_IN_CODE` or symbol information. This is the biggest technical risk of the branch.

## Other arm32 specifics to work out

- seccomp filter must match `AUDIT_ARCH_ARM`; `instruction_pointer` is 32-bit; the stub for real syscalls uses
  `r7` + `svc #0` (EABI), so `rawsys` and the restorer are rewritten in ARM assembly.
- Signal context is the arm32 `ucontext` (`arm_r0..arm_pc`, `arm_cpsr`); `rt_sigreturn` is syscall 173 on ARM EABI
  (verify) and needs `SA_RESTORER` like on arm64.
- Entry: if the entry pc has bit 0 set, start in Thumb state.
- `LC_UNIXTHREAD` for ARM uses `ARM_THREAD_STATE` (r0-r12, sp, lr, pc, cpsr).
- Address space: the guest's expected layout must fit in the 3-4 GiB the host leaves free, next to bionic and
  the emulator itself.

## Out of scope

`arm64_32` (the watchOS ILP32 ABI, `CPU_TYPE_ARM64_32`) is a third ABI and would be its own branch.

## Plan, if the gate passes

1. Static armv7 `bsed32` that traps `swi #0x80` and runs a hand-built armv7 `write` + `exit` Mach-O.
2. 32-bit Mach-O loader and initial stack.
3. TLS via safe patching (needs function starts).
4. Port the arm64 comm page and machdep handling.
5. Run an iOS ≤10 dyld the same way as on arm64.

No work on this branch until the arm64 track (ARCHITECTURE.md §6) reaches milestone 8.
