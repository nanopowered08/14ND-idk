# arm64 (main target)

Everything specific to Darwin arm64 guests. Core behavior is in [../ARCHITECTURE.md](../ARCHITECTURE.md).
Facts marked *(xnu-8019.61.5)* were checked against that XNU source (iOS 15).

## Trap path

1. The guest executes `svc #0x80` with the syscall number in `x16`.
2. Linux ignores the immediate and reads the number from `x8`, so a normal filter is useless. The seccomp
   filter instead traps **everything** except instructions inside one page of the emulator (`rawsys`),
   by checking `seccomp_data.instruction_pointer`.
3. The kernel raises `SIGSYS`; the handler runs on an alternate stack (the guest `sp` can be anything).
4. The handler reads `x16`, dispatches, writes the result into the saved register context and returns;
   `rt_sigreturn` resumes the guest after the `svc`.

`rawsys` is an aligned page holding the real-syscall stub and the signal restorer. The handler is
installed with `SA_NODEFER` so a syscall that escapes from inside it is reported (`NESTED SIGSYS`,
exit 99) instead of silently killing the process.

### Dispatch on `x16`
| x16 | Class | Table |
|---|---|---|
| `> 0` (and `< BSD_MAX`) | BSD syscall | `bsd_tab[nr]` |
| `< 0` | Mach trap | `mach_tab[-x16]` |
| `0x80000000` | machdep / platform call, number in `x3` | handled inline |
| `0x1000` | private test trap (set TLS), used by `tls.macho` only | handled inline |

### Return conventions *(xnu-8019.61.5, bsd/dev/arm/systemcalls.c)*
| Class | Success | Failure |
|---|---|---|
| BSD | `x0 = value`, carry clear | `x0 = Darwin errno`, **carry set** (`PSTATE.C`, bit 29) |
| Mach | `x0 = kern_return_t` or port name, carry clear | `x0 = kern_return_t` (no carry convention) |
| machdep | as below | silently ignored by the kernel |

### Machdep calls *(xnu-8019.61.5, osfmk/arm64/machine_routines.c `platform_syscall`)*
`x16 = 0x80000000`, call number in `x3`: `2` = set cthread (TSD base from `x0`), `3` = get cthread (result in
`x0`). `0`/`1` (cache flushes) were removed; unknown codes are ignored with `x0` untouched. Observed on a
device: dyld calls `x3 = 2` with `x0` pointing into its own data before libSystem exists.

## TLS (`tpidrro_el0`)

libSystem reads its thread pointer with `mrs xN, tpidrro_el0`. That register is read-only from EL0 on Linux and
there is no syscall to set it. So, **in memory only**, the loader rewrites every `mrs xN, tpidrro_el0`
(`0xD53BD060 | N`) in executable segments to `svc #(0x7f00 + N)`. The handler recognizes that `svc` by decoding
the instruction at `pc - 4` and writes `task.tls` into `xN`.

- Disk is never modified; patching happens after segments are copied, before `mprotect`.
- Cost: one signal per TLS read. Correct but slow; branch-to-stub patching is the planned replacement.
- Single global value; threads need a per-thread slot.
- Risk: a data word that matches the instruction pattern inside a text segment would be rewritten too.
- Edge case: if the guest's `x8` is `-1` when it traps, the kernel may overwrite `x0` with `-ENOSYS` before the
  handler reads the arguments.

## Loader

- Mach-O 64: `LC_SEGMENT_64` mapped at `vmaddr + slide` with `MAP_FIXED_NOREPLACE` (4K granularity; Mach-O's 16K
  alignment is a superset), file data copied, TLS patches applied, then `mprotect` to `initprot`.
- Entry: `LC_UNIXTHREAD` pc (offset 256 into the thread state) or `LC_MAIN` entry offset.
- Executables with `LC_MAIN` / `LC_LOAD_DYLINKER` need dyld: `bsed` loads **Apple's own dyld**
  (`BSED_DYLD` or `$BSED_ROOT/usr/lib/dyld`) at slide `0x40000000` and starts it the way the kernel does. Observed
  on iOS 15: dyld is linked at base 0 with `LC_UNIXTHREAD`.
- Fat files: arm64 slice, preferring subtype 0 over arm64e.

### Address map
```
0x0000_0000_4000_0000   dyld (slid)
0x0000_0001_0000_0000   main executable (PIE, slide 0)
0x0000_000F_FFFF_C000   comm page (read-only, 16K)
stack, mmap area        host-chosen
```

### Initial stack (kernel layout)
```
sp → [ mach_header* of main exe ][ argc ][ argv... ][ NULL ][ envp... ][ NULL ][ apple[] ][ NULL ]
```
`apple[0]` is `executable_path=<path>`; the environment is currently empty.

## Comm page

Darwin maps a read-only page at `0xFFFFFC000` *(xnu-8019.61.5, osfmk/arm/cpu_capabilities.h)* that dyld and libSystem read
directly. The fake one sets: signature (`+0x000`), version (`+0x01E`), CPU capabilities (`+0x020`, currently 0), CPU
count (`+0x022`), user page shifts (`+0x024/0x025`, 14 = 16K), cache line (`+0x026`), active/physical/logical CPUs
(`+0x034..0x036`), kernel page shift (`+0x037`), memory size (`+0x038`) and cpufamily (`+0x080`). `+0x100` (kdebug
enable, the first thing dyld faulted on) stays 0. Offsets were verified; the signature string and the cpufamily value
were not. Add fields only when something faults on them.

## Mach traps

Numbers and argument order follow XNU `osfmk/mach/syscall_sw.h` (`x16 = -N`, args in `x0..`). Implemented so far:
`task_self` (-28), `thread_self` (-27), `host_self` (-29), `mach_reply_port` (-26), `port_allocate` (-16),
`port_deallocate` (-18), `port_mod_refs` (-19), `port_insert_right` (-21), `vm_allocate` (-10), `vm_deallocate` (-12),
`vm_protect` (-14), `vm_map` (-15, anonymous form). Port names are fake but stable (`task 0x103`, `thread 0x203`, `host 0x303`, new ports `0x407, 0x507, ...`).
No real port namespace, no `mach_msg` yet.

## Pages

Apple arm64 uses 16K pages; most Android devices use 4K. Allocations are over-aligned to 16K and the comm page
reports a 16K shift. Behavior of `vm_*` on partial pages is unexamined.

## Seccomp filter notes

- The `rawsys` allow-range check compares the low 32 bits of the page address; if the page straddles a 4 GiB
  boundary the range wraps. Relink if it ever happens.
- `PR_SET_NO_NEW_PRIVS` is set before installing the filter.

## Files and process calls (mods/bsd_fs.c)

Numbers from xnu-8019.61.5 `bsd/kern/syscalls.master`; struct and flag layouts from `bsd/sys/stat.h` and `bsd/sys/fcntl.h`.

- `open`/`openat` (+ `_nocancel`): absolute guest paths get the `BSED_ROOT` prefix, `/dev/*` stays on the host; Darwin `O_*`
  flags are translated; Darwin `AT_FDCWD` (-2) becomes Linux's (-100).
- `stat64`/`lstat64`/`fstat64`: Linux `struct stat` converted to Darwin's 144-byte layout (birth time is faked from ctime).
- `access`, `readlink`, `lseek`, `pread`/`pwrite`, `close`/`read`/`write` `_nocancel`, `mprotect`, uid/gid getters: translated or
  passed through.
- `fcntl`: `F_DUPFD`, `F_GETFD/SETFD/GETFL`, `F_SETFL`, `F_DUPFD_CLOEXEC`, `F_GETPATH` (root prefix stripped); hints ignored;
  unknown commands are reported.
- `getentropy` → `getrandom`; `issetugid` → 0; `sigprocmask` is virtual (the real mask is never touched, so `SIGSYS` cannot be blocked).
- `abort_with_payload` / `terminate_with_payload`: print namespace, code and reason string, then exit 134.
- The guest's `executable_path` and `argv[0]` are rootfs-relative, not host paths.

## Shared cache (mods/shared_region.c)

dyld on iOS 15 expects the kernel to hold the system libraries in a shared region. We do it in userspace:
- `shared_region_check_np` (294): returns the first mapping's address once a cache is mapped, `EINVAL` before that (the kernel's
  behavior when no region exists); a NULL argument means "dyld unmapped it".
- `shared_region_map_and_slide_2_np` (536, new API): maps each mapping from the cache file(s) at the address dyld requests (iOS 15 caches are split into
  a main file plus sub-caches; each file owns the next `sf_mappings_count` entries of the shared mappings array), with **slide 0**
  (the kernel normally picks it). dyld then derives the slide from `check_np`, so no pointer rebasing is needed.
- `shared_region_map_and_slide_np` (438, old API, 3-mapping caches): dyld has already chosen a slide, so slide info **v2** is applied
  to the mapping flagged `VM_PROT_SLIDE` using the kernel's algorithm. v3 (arm64e) is reported and fails.
- Code signature fcntls dyld makes while validating the cache: `F_ADDFILESIGS_RETURN` (97) returns the file size as the covered range;
  `F_CHECK_LV` (98) always succeeds; `__mac_syscall` (381) always returns 0.
- Trap numbers are read as `int` (`mov w16, #-3` leaves the upper half zero). `mach_absolute_time` (-3), `mach_continuous_time` (-4)
  and `mach_timebase_info_trap` (-89) report nanoseconds with a 1/1 timebase.
