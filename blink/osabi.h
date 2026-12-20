#ifndef BLINK_OSABI_H_
#define BLINK_OSABI_H_
#include <stdbool.h>
#include <stddef.h>

#include "blink/types.h"

struct Machine;
struct OsAction;
struct stat;

// Stable service IDs retain Blink's original numbering. Only the ABI decoder
// interprets guest syscall numbers. Unmapped numbers select no service.
enum OsService {
  kOs_unknown = -1,
  kOs_read = 0x000,
  kOs_write = 0x001,
  kOs_open = 0x002,
  kOs_close = 0x003,
  kOs_stat = 0x004,
  kOs_fstat = 0x005,
  kOs_lstat = 0x006,
  kOs_poll = 0x007,
  kOs_lseek = 0x008,
  kOs_mmap = 0x009,
  kOs_mprotect = 0x00A,
  kOs_munmap = 0x00B,
  kOs_brk = 0x00C,
  kOs_rt_sigaction = 0x00D,
  kOs_rt_sigprocmask = 0x00E,
  kOs_rt_sigreturn = 0x00F,
  kOs_ioctl = 0x010,
  kOs_pread = 0x011,
  kOs_pwrite = 0x012,
  kOs_readv = 0x013,
  kOs_writev = 0x014,
  kOs_access = 0x015,
  kOs_pipe = 0x016,
  kOs_select = 0x017,
  kOs_sched_yield = 0x018,
  kOs_mremap = 0x019,
  kOs_msync = 0x01A,
  kOs_madvise = 0x01C,
  kOs_dup = 0x020,
  kOs_dup2 = 0x021,
  kOs_pause = 0x022,
  kOs_nanosleep = 0x023,
  kOs_getitimer = 0x024,
  kOs_alarm = 0x025,
  kOs_setitimer = 0x026,
  kOs_getpid = 0x027,
  kOs_sendfile = 0x028,
  kOs_socket = 0x029,
  kOs_connect = 0x02A,
  kOs_accept = 0x02B,
  kOs_sendto = 0x02C,
  kOs_recvfrom = 0x02D,
  kOs_sendmsg = 0x02E,
  kOs_recvmsg = 0x02F,
  kOs_shutdown = 0x030,
  kOs_bind = 0x031,
  kOs_listen = 0x032,
  kOs_getsockname = 0x033,
  kOs_getpeername = 0x034,
  kOs_socketpair = 0x035,
  kOs_setsockopt = 0x036,
  kOs_getsockopt = 0x037,
  kOs_clone = 0x038,
  kOs_fork = 0x039,
  kOs_vfork = 0x03A,
  kOs_execve = 0x03B,
  kOs_exit = 0x03C,
  kOs_wait4 = 0x03D,
  kOs_kill = 0x03E,
  kOs_uname = 0x03F,
  kOs_fcntl = 0x048,
  kOs_flock = 0x049,
  kOs_fsync = 0x04A,
  kOs_fdatasync = 0x04B,
  kOs_truncate = 0x04C,
  kOs_ftruncate = 0x04D,
  kOs_getcwd = 0x04F,
  kOs_chdir = 0x050,
  kOs_fchdir = 0x051,
  kOs_rename = 0x052,
  kOs_mkdir = 0x053,
  kOs_rmdir = 0x054,
  kOs_creat = 0x055,
  kOs_link = 0x056,
  kOs_unlink = 0x057,
  kOs_symlink = 0x058,
  kOs_readlink = 0x059,
  kOs_chmod = 0x05A,
  kOs_fchmod = 0x05B,
  kOs_chown = 0x05C,
  kOs_fchown = 0x05D,
  kOs_lchown = 0x05E,
  kOs_umask = 0x05F,
  kOs_gettimeofday = 0x060,
  kOs_getrlimit = 0x061,
  kOs_getrusage = 0x062,
  kOs_sysinfo = 0x063,
  kOs_times = 0x064,
  kOs_getuid = 0x066,
  kOs_getgid = 0x068,
  kOs_setuid = 0x069,
  kOs_setgid = 0x06A,
  kOs_geteuid = 0x06B,
  kOs_getegid = 0x06C,
  kOs_setpgid = 0x06D,
  kOs_getppid = 0x06E,
  kOs_getpgrp = 0x06F,
  kOs_setsid = 0x070,
  kOs_setreuid = 0x071,
  kOs_setregid = 0x072,
  kOs_getgroups = 0x073,
  kOs_setgroups = 0x074,
  kOs_setresuid = 0x075,
  kOs_getresuid = 0x076,
  kOs_setresgid = 0x077,
  kOs_getresgid = 0x078,
  kOs_getpgid = 0x079,
  kOs_getsid = 0x07C,
  kOs_rt_sigpending = 0x07F,
  kOs_rt_sigtimedwait = 0x080,
  kOs_rt_sigsuspend = 0x082,
  kOs_sigaltstack = 0x083,
  kOs_utime = 0x084,
  kOs_mknod = 0x085,
  kOs_statfs = 0x089,
  kOs_fstatfs = 0x08A,
  kOs_getpriority = 0x08C,
  kOs_setpriority = 0x08D,
  kOs_sched_set_param = 0x08E,
  kOs_sched_get_param = 0x08F,
  kOs_sched_set_scheduler = 0x090,
  kOs_sched_get_scheduler = 0x091,
  kOs_sched_get_priority_max = 0x092,
  kOs_sched_get_priority_min = 0x093,
  kOs_prctl = 0x09D,
  kOs_arch_prctl = 0x09E,
  kOs_setrlimit = 0x0A0,
  kOs_chroot = 0x0A1,
  kOs_sync = 0x0A2,
  kOs_mount = 0x0A5,
  kOs_gettid = 0x0BA,
  kOs_tkill = 0x0C8,
  kOs_time = 0x0C9,
  kOs_futex = 0x0CA,
  kOs_sched_set_affinity = 0x0CB,
  kOs_sched_get_affinity = 0x0CC,
  kOs_epoll_create = 0x0D5,
  kOs_getdents = 0x0D9,
  kOs_set_tid_address = 0x0DA,
  kOs_fadvise = 0x0DD,
  kOs_clock_settime = 0x0E3,
  kOs_clock_gettime = 0x0E4,
  kOs_clock_getres = 0x0E5,
  kOs_clock_nanosleep = 0x0E6,
  kOs_exit_group = 0x0E7,
  kOs_epoll_wait = 0x0E8,
  kOs_epoll_ctl = 0x0E9,
  kOs_tgkill = 0x0EA,
  kOs_utimes = 0x0EB,
  kOs_openat = 0x101,
  kOs_mkdirat = 0x102,
  kOs_mknodat = 0x103,
  kOs_fchownat = 0x104,
  kOs_futimesat = 0x105,
  kOs_fstatat = 0x106,
  kOs_unlinkat = 0x107,
  kOs_renameat = 0x108,
  kOs_linkat = 0x109,
  kOs_symlinkat = 0x10A,
  kOs_readlinkat = 0x10B,
  kOs_fchmodat = 0x10C,
  kOs_faccessat = 0x10D,
  kOs_pselect6 = 0x10E,
  kOs_ppoll = 0x10F,
  kOs_unshare = 0x110,
  kOs_set_robust_list = 0x111,
  kOs_get_robust_list = 0x112,
  kOs_utimensat = 0x118,
  kOs_epoll_pwait = 0x119,
  kOs_signalfd = 0x11A,
  kOs_timerfd_create = 0x11B,
  kOs_eventfd = 0x11C,
  kOs_timerfd_settime = 0x11E,
  kOs_timerfd_gettime = 0x11F,
  kOs_accept4 = 0x120,
  kOs_signalfd4 = 0x121,
  kOs_eventfd2 = 0x122,
  kOs_epoll_create1 = 0x123,
  kOs_dup3 = 0x124,
  kOs_pipe2 = 0x125,
  kOs_preadv = 0x127,
  kOs_pwritev = 0x128,
  kOs_recvmmsg = 0x12B,
  kOs_prlimit = 0x12E,
  kOs_sendmmsg = 0x133,
  kOs_renameat2 = 0x13C,
  kOs_getrandom = 0x13E,
  kOs_execveat = 0x142,
  kOs_copy_file_range = 0x146,
  kOs_preadv2 = 0x147,
  kOs_pwritev2 = 0x148,
  kOs_statx = 0x14C,
  kOs_close_range = 0x1B4,
  kOs_faccessat2 = 0x1b7,
  kOs_epoll_pwait2 = 0x1B9,
  kOs_landlock_create_ruleset = 0x1BC,
  kOs_cosmo_probe = 0x500,
};

// Only fields displayed by strace, independent of the host's field widths.
struct OsStat {
  u64 size, blocks, nlink, dev, ino, rdev, blksize;
  u32 mode, uid, gid;
};

struct OsCall {
  u64 number;
  u64 args[6];
};

// Checked copies return 0 or -1 with host errno. Keep debugger attribution
// distinct from untracked loader writes. Views are syscall-scoped and must
// remain valid through restart. A non-pinning core must stage its own data.
struct OsMemory {
  int (*copyin)(struct Machine*, void*, i64, u64);
  int (*copyout)(struct Machine*, i64, const void*, u64);
  int (*store)(struct Machine*, i64, void*, u64);
  bool (*valid)(struct Machine*, i64, i64, int);
  void* (*read)(struct Machine*, i64, size_t);
  void* (*write)(struct Machine*, i64, size_t);
  void* (*readwrite)(struct Machine*, i64, size_t);
  void* (*view)(struct Machine*, i64, size_t, int);
  char* (*string)(struct Machine*, i64);
  u8* (*word)(struct Machine*, i64);
  u8* (*pin)(struct Machine*, i64, int);
};

// Installed on System before loading a program. Threads and nested signal
// handlers share the immutable ABI, never a syscall argument buffer.
struct OsAbi {
  const struct OsMemory* memory;
  u64 task_size;
  enum OsService (*decode)(u64);
  void (*result)(struct Machine*, u64);
  u64 (*stack)(struct Machine*);
  void (*set_stack)(struct Machine*, u64);
  void (*set_tls)(struct Machine*, u64);
  void (*clone_args)(u64*, u64*);
  void (*after_fork)(struct Machine*);
  void (*run_thread)(struct Machine*);
  // Runs a handler to its sigreturn from inside the blocking call it
  // interrupted. Null when the ABI unwinds that call instead, the way a
  // kernel returns to user mode. An interrupted call then only claims the
  // signal (m->sigclaimed) and says whether it may run again
  // (m->restartable). The ABI delivers once the call has returned and its
  // result is known, so a call that did part of its work keeps that result,
  // and only one that ended with EINTR is restarted, under SA_RESTART.
  void (*run_handler)(struct Machine*);
  int (*arch_prctl)(struct Machine*, int, i64);
  int (*cpu_prctl)(struct Machine*, int, i64);

  const char* machine;
  void (*entry)(struct Machine*, i64);
  // Extra key/value pairs, in stack order. NULL output queries pair count.
  size_t (*auxv)(struct Machine*, i64*);
  int (*put_stat)(struct Machine*, i64, const struct stat*);
  int (*peek_stat)(struct Machine*, i64, struct OsStat*);
  size_t action_size;
  u32 action_flags;
  int (*get_action)(struct Machine*, i64, struct OsAction*);
  int (*peek_action)(struct Machine*, i64, struct OsAction*);
  int (*put_action)(struct Machine*, i64, const struct OsAction*);
  int (*validate_handler)(struct Machine*, const struct OsAction*);
  int (*put_info)(struct Machine*, i64, int, int, int, int, int);
  void (*deliver)(struct Machine*, int, int, int, int, int);
  void (*restore)(struct Machine*);
  // The smallest alternate stack sigaltstack accepts: the architecture's
  // MINSIGSTKSZ, sized to hold its signal frame.
  u64 minsigstksz;
  size_t event_size;
  size_t event_data;
};

extern const struct OsMemory kPagedMemory;
extern const struct OsAbi kX86Abi;
// Pass the ABI installed on m->system. The call is a thread-local snapshot
// that must survive recursive signal delivery and a fork rewind.
void OsSyscall(struct Machine*, const struct OsCall*, const struct OsAbi*);

#ifdef BLINK_A64
extern const struct OsAbi kArm64Abi;
static inline const struct OsAbi* A64OsAbi(void) { return &kArm64Abi; }
#else
static inline const struct OsAbi* A64OsAbi(void) { return NULL; }
#endif
#endif /* BLINK_OSABI_H_ */
