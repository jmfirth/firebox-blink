#ifdef BLINK_A64
#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "blink/assert.h"
#include "blink/bus.h"
#include "blink/endian.h"
#include "blink/errno.h"
#include "blink/flag.h"
#include "blink/machine.h"
#include "blink/osmemory.h"
#include "blink/signal.h"
#include "blink/syscall.h"
#include "blink/timespec.h"
#include "blink/util.h"

// Linux asm-generic LP64. Service IDs are private to the common dispatcher.
static enum OsService Decode(u64 n) {
  switch (n) {
    case 17: return kOs_getcwd;
    case 19: return kOs_eventfd2;
    case 20: return kOs_epoll_create1;
    case 21: return kOs_epoll_ctl;
    case 22: return kOs_epoll_pwait;
    case 23: return kOs_dup;
    case 24: return kOs_dup3;
    case 25: return kOs_fcntl;
    case 29: return kOs_ioctl;
    case 32: return kOs_flock;
    case 33: return kOs_mknodat;
    case 34: return kOs_mkdirat;
    case 35: return kOs_unlinkat;
    case 36: return kOs_symlinkat;
    case 37: return kOs_linkat;
    case 38: return kOs_renameat;
    case 40: return kOs_mount;
    case 43: return kOs_statfs;
    case 44: return kOs_fstatfs;
    case 45: return kOs_truncate;
    case 46: return kOs_ftruncate;
    case 48: return kOs_faccessat;
    case 49: return kOs_chdir;
    case 50: return kOs_fchdir;
    case 51: return kOs_chroot;
    case 52: return kOs_fchmod;
    case 53: return kOs_fchmodat;
    case 54: return kOs_fchownat;
    case 55: return kOs_fchown;
    case 56: return kOs_openat;
    case 57: return kOs_close;
    case 59: return kOs_pipe2;
    case 61: return kOs_getdents;
    case 62: return kOs_lseek;
    case 63: return kOs_read;
    case 64: return kOs_write;
    case 65: return kOs_readv;
    case 66: return kOs_writev;
    case 67: return kOs_pread;
    case 68: return kOs_pwrite;
    case 69: return kOs_preadv;
    case 70: return kOs_pwritev;
    case 71: return kOs_sendfile;
    case 72: return kOs_pselect6;
    case 73: return kOs_ppoll;
    case 74: return kOs_signalfd4;
    case 78: return kOs_readlinkat;
    case 79: return kOs_fstatat;
    case 80: return kOs_fstat;
    case 81: return kOs_sync;
    case 82: return kOs_fsync;
    case 83: return kOs_fdatasync;
    case 85: return kOs_timerfd_create;
    case 86: return kOs_timerfd_settime;
    case 87: return kOs_timerfd_gettime;
    case 88: return kOs_utimensat;
    case 93: return kOs_exit;
    case 94: return kOs_exit_group;
    case 96: return kOs_set_tid_address;
    case 97: return kOs_unshare;
    case 98: return kOs_futex;
    case 99: return kOs_set_robust_list;
    case 100: return kOs_get_robust_list;
    case 101: return kOs_nanosleep;
    case 102: return kOs_getitimer;
    case 103: return kOs_setitimer;
    case 112: return kOs_clock_settime;
    case 113: return kOs_clock_gettime;
    case 114: return kOs_clock_getres;
    case 115: return kOs_clock_nanosleep;
    case 118: return kOs_sched_set_param;
    case 119: return kOs_sched_set_scheduler;
    case 120: return kOs_sched_get_scheduler;
    case 121: return kOs_sched_get_param;
    case 122: return kOs_sched_set_affinity;
    case 123: return kOs_sched_get_affinity;
    case 124: return kOs_sched_yield;
    case 125: return kOs_sched_get_priority_max;
    case 126: return kOs_sched_get_priority_min;
    case 129: return kOs_kill;
    case 130: return kOs_tkill;
    case 131: return kOs_tgkill;
    case 132: return kOs_sigaltstack;
    case 133: return kOs_rt_sigsuspend;
    case 134: return kOs_rt_sigaction;
    case 135: return kOs_rt_sigprocmask;
    case 136: return kOs_rt_sigpending;
    case 137: return kOs_rt_sigtimedwait;
    case 138: return kOs_rt_sigqueueinfo;
    case 139: return kOs_rt_sigreturn;
    case 140: return kOs_setpriority;
    case 141: return kOs_getpriority;
    case 143: return kOs_setregid;
    case 144: return kOs_setgid;
    case 145: return kOs_setreuid;
    case 146: return kOs_setuid;
    case 147: return kOs_setresuid;
    case 148: return kOs_getresuid;
    case 149: return kOs_setresgid;
    case 150: return kOs_getresgid;
    case 153: return kOs_times;
    case 154: return kOs_setpgid;
    case 155: return kOs_getpgid;
    case 156: return kOs_getsid;
    case 157: return kOs_setsid;
    case 158: return kOs_getgroups;
    case 159: return kOs_setgroups;
    case 160: return kOs_uname;
    case 163: return kOs_getrlimit;
    case 164: return kOs_setrlimit;
    case 165: return kOs_getrusage;
    case 166: return kOs_umask;
    case 167: return kOs_prctl;
    case 169: return kOs_gettimeofday;
    case 172: return kOs_getpid;
    case 173: return kOs_getppid;
    case 174: return kOs_getuid;
    case 175: return kOs_geteuid;
    case 176: return kOs_getgid;
    case 177: return kOs_getegid;
    case 178: return kOs_gettid;
    case 179: return kOs_sysinfo;
    case 198: return kOs_socket;
    case 199: return kOs_socketpair;
    case 200: return kOs_bind;
    case 201: return kOs_listen;
    case 202: return kOs_accept;
    case 203: return kOs_connect;
    case 204: return kOs_getsockname;
    case 205: return kOs_getpeername;
    case 206: return kOs_sendto;
    case 207: return kOs_recvfrom;
    case 208: return kOs_setsockopt;
    case 209: return kOs_getsockopt;
    case 210: return kOs_shutdown;
    case 211: return kOs_sendmsg;
    case 212: return kOs_recvmsg;
    case 214: return kOs_brk;
    case 215: return kOs_munmap;
    case 216: return kOs_mremap;
    case 220: return kOs_clone;
    case 221: return kOs_execve;
    case 222: return kOs_mmap;
    case 223: return kOs_fadvise;
    case 226: return kOs_mprotect;
    case 227: return kOs_msync;
    case 228: return kOs_mlock;
    case 229: return kOs_munlock;
    case 230: return kOs_mlockall;
    case 231: return kOs_munlockall;
    case 284: return kOs_mlock2;
    case 233: return kOs_madvise;
    case 240: return kOs_rt_tgsigqueueinfo;
    case 242: return kOs_accept4;
    case 243: return kOs_recvmmsg;
    case 260: return kOs_wait4;
    case 261: return kOs_prlimit;
    case 269: return kOs_sendmmsg;
    case 276: return kOs_renameat2;
    case 278: return kOs_getrandom;
    case 281: return kOs_execveat;
    case 285: return kOs_copy_file_range;
    case 286: return kOs_preadv2;
    case 287: return kOs_pwritev2;
    case 291: return kOs_statx;
    case 436: return kOs_close_range;
    case 439: return kOs_faccessat2;
    case 441: return kOs_epoll_pwait2;
    case 444: return kOs_landlock_create_ruleset;
    default: return kOs_unknown;
  }
}

static void Result(struct Machine *m, u64 x) { a64_result(&m->arm, x); }
static u64 Stack(struct Machine *m) { return m->arm.sp; }
static void SetStack(struct Machine *m, u64 sp) { m->arm.sp = sp; }
static void SetTls(struct Machine *m, u64 tls) { m->arm.tpidr_el0 = tls; }
static void CloneArgs(u64 *ctid, u64 *tls) {
  u64 tmp = *ctid;
  *ctid = *tls;
  *tls = tmp;
}
static void AfterFork(struct Machine *m) { a64_flush_pages(1); }
static int Unsupported(struct Machine *m, int op, i64 arg) { return einval(); }

static size_t Auxv(struct Machine *m, i64 *p) {
  // A bit may stand here only if the core executes everything behind it. It
  // does for Armv8.0's FP and vector instructions, AES, the 64-bit PMULL,
  // SHA-1, SHA-256, SHA-512 and the eight CRC32 and CRC32C forms. It has more
  // (SHA-3, dot products), which stay undeclared until each is shown whole.
  // /proc/cpuinfo says the same.
  if (p) {
    p[0] = 16;
    p[1] = 1 << 0 | 1 << 1 |                      // FP, ASIMD
           1 << 3 | 1 << 4 | 1 << 5 | 1 << 6 |  // AES, PMULL, SHA1, SHA2
           1 << 7 | 1 << 21;                      // CRC32, SHA512
    p[2] = 26;
    p[3] = 0;
  }
  return 2;
}

static void Entry(struct Machine *m, i64 prog) {
  static void *cache;
  const u32 restorer[] = {0xd2801168, 0xd4000001}; // mov x8,139; svc 0
  if (!cache) unassert((cache = malloc(a64_cache_size())));
  a64_set_cache(cache);
  a64_share_counts(g_bus->arm_flushes);
  a64_flush_pages(1);
  m->arm.pc = m->ip;
  i64 addr = FindVirtual(m->system, 0x600000000000, 4096);
  unassert(addr != -1);
  unassert(ReserveVirtual(m->system, addr, 4096, PAGE_U, -1, 0, 0, 0) != -1);
  u8 *page = LookupAddress(m, addr);
  unassert(page);
  memcpy(page, restorer, sizeof(restorer));
  m->system->sigreturn_pc = addr;
}

// statfs shares the common LP64 layout. struct stat uses 32-bit
// st_nlink and st_blksize and a pad word after st_rdev.
static int PutStat(struct Machine *m, i64 addr, const struct stat *st) {
  u8 buf[128] = {0};
  Write64(buf, st->st_dev);
  Write64(buf + 8, st->st_ino);
  Write32(buf + 16, st->st_mode);
  Write32(buf + 20, st->st_nlink);
  Write32(buf + 24, st->st_uid);
  Write32(buf + 28, st->st_gid);
  Write64(buf + 32, st->st_rdev);
  Write64(buf + 48, st->st_size);
  Write32(buf + 56, st->st_blksize);
  Write64(buf + 64, st->st_blocks);
  Write64(buf + 72, st->st_atim.tv_sec);
  Write64(buf + 80, st->st_atim.tv_nsec);
  Write64(buf + 88, st->st_mtim.tv_sec);
  Write64(buf + 96, st->st_mtim.tv_nsec);
  Write64(buf + 104, st->st_ctim.tv_sec);
  Write64(buf + 112, st->st_ctim.tv_nsec);
  return OsCopyOut(m, addr, buf, sizeof(buf));
}

static int PeekStat(struct Machine *m, i64 addr, struct OsStat *st) {
  const u8 *p = OsRead(m, addr, 128);
  if (!p) return -1;
  st->dev = Read64(p);
  st->ino = Read64(p + 8);
  st->mode = Read32(p + 16);
  st->nlink = Read32(p + 20);
  st->uid = Read32(p + 24);
  st->gid = Read32(p + 28);
  st->rdev = Read64(p + 32);
  st->size = Read64(p + 48);
  st->blksize = Read32(p + 56);
  st->blocks = Read64(p + 64);
  return 0;
}

static int GetAction(struct Machine *m, i64 addr, struct OsAction *a) {
  u8 p[32];
  if (OsCopyIn(m, p, addr, 32)) return -1;
  a->handler = Read64(p);
  a->flags = Read64(p + 8);
  a->restorer = Read64(p + 16);
  a->mask = Read64(p + 24);
  return 0;
}

static int PutAction(struct Machine *m, i64 addr, const struct OsAction *a) {
  u8 p[32];
  Write64(p, a->handler);
  Write64(p + 8, a->flags);
  Write64(p + 16, a->restorer);
  Write64(p + 24, a->mask);
  return OsCopyOut(m, addr, p, 32);
}

static int Validate(struct Machine *m, const struct OsAction *a) {
  return 0; // AArch64 defaults to the kernel-supplied trampoline.
}

static void Info(u8 *p, int sig, const struct SigInfo *si) {
  Write32(p, sig);
  Write32(p + 4, si->err);
  Write32(p + 8, si->code);
  Write32(p + 16, si->pid);
  Write32(p + 20, si->uid);
  Write64(p + 24, si->value);
}
static int PutInfo(struct Machine *m, i64 addr, int sig,
                   const struct SigInfo *si) {
  u8 info[128] = {0};
  Info(info, sig, si);
  return OsCopyOut(m, addr, info, sizeof(info));
}

// rt_sigframe = siginfo, ucontext (176 bytes before uc_mcontext),
// sigcontext (288 before the aligned extension area), records, terminator.
enum { Context = 128, Sc = Context + 176, Ext = Sc + 288, Frame = Ext + 4096 };
static void Deliver(struct Machine *m, int sig, const struct SigInfo *si) {
  // The frame record {x29, x30} sits directly above the frame, and x29
  // points at it, so an unwinder can walk out of the handler.
  u8 frame[Frame + 16] = {0};
  A64State *s = &m->arm;
  struct OsAction *a = &m->system->hands[sig - 1];
  u64 sp = s->sp;
  u64 base = Read64(m->sigaltstack.sp), size = Read64(m->sigaltstack.size);
  u32 flags = Read32(m->sigaltstack.flags);
  bool onstack = !(flags & SS_DISABLE_LINUX) && sp - base < size;
  // At the exit of a call a signal interrupted, the saved context is where
  // that call ends: x0 holds its result, or for SA_RESTART on a restartable
  // call that ended with EINTR the SVC runs again with its first argument
  // back in x0 (Finish sets m->restartable for exactly that case).
  bool again = m->restartable && (a->flags & SA_RESTART_LINUX);
  m->restartable = false;
  Info(frame, sig, si);
  if (si->code > 0 && (sig == SIGILL_LINUX || sig == SIGSEGV_LINUX ||
                   sig == SIGBUS_LINUX || sig == SIGTRAP_LINUX ||
                   sig == SIGFPE_LINUX)) {
    Write64(frame + 16, m->faultaddr);
    Write64(frame + Sc, m->faultaddr);
  }
  memcpy(frame + Context + 16, &m->sigaltstack, 24);
  if (onstack) Write32(frame + Context + 24, SS_ONSTACK_LINUX);
  Write64(frame + Context + 40, m->tempmask ? m->savedmask : m->sigmask);
  m->tempmask = false;
  memcpy(frame + Sc + 8, s->x, sizeof(s->x));
  if (again) Write64(frame + Sc + 8, m->svc_x0);
  Write64(frame + Sc + 256, s->sp);
  Write64(frame + Sc + 264, s->pc - (again ? 4 : 0));
  Write64(frame + Sc + 272, s->nzcv);
  Write32(frame + Ext, 0x46508001);
  Write32(frame + Ext + 4, 528);
  Write32(frame + Ext + 8, s->fpsr);
  Write32(frame + Ext + 12, s->fpcr);
  memcpy(frame + Ext + 16, s->v, sizeof(s->v));
  if (m->esr) {
    Write32(frame + Ext + 528, 0x45535201);
    Write32(frame + Ext + 532, 16);
    Write64(frame + Ext + 536, m->esr);
    m->esr = 0;
  }
  if ((a->flags & SA_ONSTACK_LINUX) && !(flags & SS_DISABLE_LINUX) && !onstack)
    sp = base + size;
  sp = ((sp - 16) & -16ull) - Frame;
  Write64(frame + Frame, s->x[29]);
  Write64(frame + Frame + 8, s->x[30]);
  if (OsCopyOut(m, sp, frame, sizeof(frame)))
    TerminateSignal(m, SIGSEGV_LINUX, m->segvcode);
  if (flags & SS_AUTODISARM_LINUX) Write32(m->sigaltstack.flags, SS_DISABLE_LINUX);
  m->sigmask |= a->mask;
  if (!(a->flags & SA_NODEFER_LINUX)) m->sigmask |= 1ull << (sig - 1);
  s->x[0] = sig;
  s->x[1] = s->sp = sp;
  s->x[2] = sp + Context;
  s->x[29] = sp + Frame;
  s->x[30] = a->flags & SA_RESTORER_LINUX ? a->restorer : m->system->sigreturn_pc;
  s->pc = a->handler;
}

// Walks the records of a frame's extension area as Linux's
// parse_user_sigframe does, and returns the offset of its one FPSIMD record,
// or 0 for a frame Linux refuses. Each record is a magic and a size. The
// list ends at a record of magic zero, whose size must be zero too. This
// CPU has FPSIMD and nothing more, so the only other record that may
// appear is the fault syndrome, which is skipped. A record of any other
// kind, a second FPSIMD record, a size that is short, unaligned or runs
// past the area, and a list with no FPSIMD record are all refused.
static unsigned FindFpsimd(const u8 *frame) {
  unsigned at = 0;
  for (unsigned offset = Ext;;) {
    if (Frame - offset < 8) return 0;
    u32 magic = Read32(frame + offset), size = Read32(frame + offset + 4);
    if (Frame - offset < size) return 0;
    if (!magic) return size ? 0 : at;
    if (magic == 0x46508001) {  // FPSIMD_MAGIC
      if (at || size != 528) return 0;
      at = offset;
    } else if (magic != 0x45535201) {  // ESR_MAGIC
      return 0;
    }
    if (size < 8 || (size & 15)) return 0;
    offset += size;
  }
}

static void Restore(struct Machine *m) {
  u8 frame[Frame];
  unsigned fp = 0;
  A64State *s = &m->arm;
  bool bad = s->sp & 15;
  if (!bad) {
    // Linux restores the mask and the general registers before it looks at
    // the FP record, and takes a frame it cannot read as zeros.
    if (OsCopyIn(m, frame, s->sp, Frame)) {
      memset(frame, 0, Frame);
      bad = true;
    } else {
      m->sigmask = Read64(frame + Context + 40) & ~((1ull << 8) | (1ull << 18));
      RouteSharedSignals(m);
    }
    memcpy(s->x, frame + Sc + 8, sizeof(s->x));
    s->sp = Read64(frame + Sc + 256);
    s->pc = Read64(frame + Sc + 264);
    s->nzcv = Read64(frame + Sc + 272) & 0xf0000000;
    bad |= !(fp = FindFpsimd(frame));
  }
  if (bad) {
    // A bad frame is a SIGSEGV a handler may catch, raised at whatever the
    // stack pointer is by now: ACCERR if any mapping lies above it.
    m->faultaddr = s->sp;
    LOCK(&m->system->mmap_lock);
    bool above = IsMappedAbove(m->system, s->sp);
    UNLOCK(&m->system->mmap_lock);
    DeliverSignalToUser(m, SIGSEGV_LINUX,
                        above ? SEGV_ACCERR_LINUX : SEGV_MAPERR_LINUX);
    return;
  }
  // the bits MSR FPSR and MSR FPCR can set in this CPU
  s->fpsr = Read32(frame + fp + 8) & 0x0800009f;
  s->fpcr = Read32(frame + fp + 12) & 0x07c00000;
  memcpy(s->v, frame + fp + 16, sizeof(s->v));
  memcpy(&m->sigaltstack, frame + Context + 16, 24);
  Write32(m->sigaltstack.flags, Read32(m->sigaltstack.flags) & ~SS_ONSTACK_LINUX);
  atomic_store_explicit(&m->attention, true, memory_order_release);
}

// AArch64 swaps the two pairs of architecture-specific open bits.
static u64 OpenFlags(u64 flags) {
  return (flags & ~0x3c000ull) | ((flags & 0xc000) << 2) |
         ((flags & 0x30000) >> 2);
}

static int Mincore(struct Machine *m, u64 addr, u64 len, u64 vec) {
  u8 bytes[256];
  if (addr & 4095) return -22;
  if (addr >= 0x800000000000ull || len > 0x800000000000ull - addr) return -12;
  u64 count = (len + 4095) >> 12;
  while (count) {
    unsigned n = count < sizeof(bytes) ? count : sizeof(bytes);
    LOCK(&m->system->mmap_lock);
    for (unsigned i = 0; i < n; i++, addr += 4096) {
      u64 pte = LoadLeafPte(m->system, addr);
      if (!(pte & PAGE_V)) {
        UNLOCK(&m->system->mmap_lock);
        return -12;
      }
      // In core means the guest has a page there. A file page counts
      // before its first touch, as one in the page cache does on Linux,
      // and so does an anonymous page that was only read.
      bytes[i] = IsUnloadedPte(pte) ||
                 (!(pte & PAGE_RSRV) &&
                  (!(pte & PAGE_COLD) || (pte & (PAGE_DISK | PAGE_SEEN))));
    }
    int rc = OsCopyOut(m, vec, bytes, n);
    UNLOCK(&m->system->mmap_lock);
    if (rc) return -14;
    vec += n;
    count -= n;
  }
  return 0;
}

// The exit of a call that claimed a signal: Linux's do_signal. The result
// is in x0 by now. The handler's frame saves it as it stands, unless the
// call ended with EINTR, may be restarted and the handler has SA_RESTART.
// Then the frame resumes at the SVC, with its first argument back. If no
// handler is due after all (its disposition changed meanwhile) an
// interrupted call simply runs again. A temporary mask stays in force
// until the handler is entered and the frame holds the caller's mask.
static void Finish(struct Machine *m) {
  A64State *s = &m->arm;
  bool eintr = !m->interrupted && s->x[0] == (u64)-EINTR_LINUX;
  m->sigclaimed = false;
  m->restartable = eintr && m->restartable;
  int delivered = SettleSignals(m, false);
  m->restartable = false;
  if (!delivered && eintr) {
    s->x[0] = m->svc_x0;
    s->pc -= 4;
  }
  if (m->tempmask) {
    m->sigmask = m->savedmask;
    m->tempmask = false;
  }
  CheckUnmasked(m);
}

static void Service(struct Machine *m) {
  A64State *s = &m->arm;
  struct OsCall call = {.number = a64_sysno(s)};
  for (int i = 0; i < 6; i++) call.args[i] = a64_arg(s, i);
  m->svc_x0 = s->x[0];
  m->sigclaimed = m->restartable = false;
  if (call.number == 232)
    return Result(m, Mincore(m, call.args[0], call.args[1], call.args[2]));
  if (call.number == 435) { // clone3
    u64 args[11] = {0};
    u64 size = call.args[1];  // all 64 bits: 4 GiB and a bit is too big
    if (size < 64) return Result(m, -22);
    if (size > 4096) return Result(m, -7);
    // A newer libc may pass a longer struct. Linux accepts it while every
    // byte past the fields it knows is zero, and answers E2BIG otherwise.
    for (u64 i = sizeof(args); i < size;) {
      u8 tail[256];
      size_t n = size - i < sizeof(tail) ? size - i : sizeof(tail);
      if (OsCopyIn(m, tail, call.args[0] + i, n)) return Result(m, -14);
      for (size_t j = 0; j < n; j++)
        if (tail[j]) return Result(m, -7);
      i += n;
    }
    if (size > sizeof(args)) size = sizeof(args);
    if (OsCopyIn(m, args, call.args[0], size)) return Result(m, -14);
    if ((args[0] & 255) || args[4] > 64 || !!args[5] != !!args[6] ||
        args[5] + args[6] < args[5]) return Result(m, -22);
    if (args[9] || (args[0] >> 32)) return Result(m, -38);
    call = (struct OsCall){220, {args[0] | args[4], args[5] + args[6],
                                 args[3], args[7], args[2], 0}};
  }
  if (call.number == 56) call.args[2] = OpenFlags(call.args[2]);
  if (call.number == 59) call.args[1] = OpenFlags(call.args[1]);
  if (call.number == 25 && call.args[1] == 4)
    call.args[2] = OpenFlags(call.args[2]);
  OsSyscall(m, &call, m->system->abi);
  if (call.number == 25 && call.args[1] == 3 && (i64)s->x[0] >= 0)
    s->x[0] = OpenFlags(s->x[0]);
  if (m->sigclaimed) Finish(m);
}

// Tells the core which code pages can be the same memory under another address
// or in another process: those at the same place of a file. Which file is left
// out, because every mount reports the same device; two files at one place cost
// a decode and no more. Shared memory without a file is one share.
static unsigned GetShare(struct System *s, i64 va, u64 pte) {
  if (!(pte & PAGE_MUG)) return 0;
  u64 place = 0;
  LOCK(&s->filemaps_lock);
  struct FileMap *fm = pte & PAGE_FILE ? GetFileMap(s, va) : 0;
  if (fm && fm->offset != -1) place = (u64)(fm->offset + (va - fm->virt)) / 4096;
  UNLOCK(&s->filemaps_lock);
  return 1 + place % 254;  // 255 is what the core counts unknown pages in
}

// A miss is serviced here, never from the interpreter. The mmap mutex
// serializes runners, page recycling and mapping changes. Drop it before
// signal handling and blocking services, including a fork checkpoint.
// A file page that is not in memory is left to the caller, which loads it
// after dropping the mutex: reading a file may take long.
static bool Refill(struct Machine *m, A64Stop *stop, bool *unloaded) {
  u64 va = stop->address & -4096ull;
  u64 mask = stop->access == A64_EXEC ? PAGE_XD :
             stop->access == A64_WRITE ? PAGE_RW : PAGE_U;
  u64 need = mask & ~PAGE_XD;
  LOCK(&m->system->arm_lock);
  u64 flushes = m->system->arm_flushes;
  UNLOCK(&m->system->arm_lock);
  u64 pte = va < 0x800000000000ull ? LoadLeafPte(m->system, va) : 0;
  if ((pte & PAGE_V) && IsUnloadedPte(pte) && (pte & mask) == need) {
    *unloaded = true;
    return false;
  }
  m->segvcode = 0;
  pte = va < 0x800000000000ull ? FindGuestPage(m, va, mask, need) : 0;
  if (!pte && (m->segvcode & kSegvBus)) {  // past the end of its file
    stop->signo = SIGBUS_LINUX;
    stop->si_code = m->segvcode & ~kSegvBus;
    return false;
  }
  unsigned prot = (pte & PAGE_U ? A64_READ : 0) |
                  (pte & PAGE_RW ? A64_WRITE : 0) |
                  (pte & PAGE_XD ? 0 : A64_EXEC);
  if (!pte || !(prot & stop->access)) {
    stop->si_code = pte ? 2 : 1;
    return false;
  }
  u8 *page = GetPageAddress(m->system, pte, false);
  if (!page) return false;
  // Another process can have cut the file of a shared mapping before this page.
  // Only the host knows, and its SIGBUS inside the core would lose the program
  // counter. So the page is touched here, where the registers stand at the
  // instruction.
  if ((pte & PAGE_MUG) && (prot & A64_READ)) {
    m->faultaddr = stop->address;
    m->esr = 0x92000007 | (stop->access == A64_WRITE ? 64 : 0);
    m->canhalt = true;
    (void)*(volatile u8 *)page;
    m->canhalt = false;
    m->esr = 0;
  }
  unsigned share = GetShare(m->system, va, pte);
  // Bind reads alone until the first write charges a zero or COW page.
  if ((pte & PAGE_COLD) || (pte & (PAGE_DISK | PAGE_MUG | PAGE_COW)) == PAGE_DISK)
    prot &= ~A64_WRITE;
  // A changed file unloads its pages without the mmap mutex, and flushes the
  // core after that. So the entry has to be the same under the core's lock:
  // then the flush is still to come. If it is not, the core stops here again,
  // and our TLB, which may have given us an older entry, is not asked. Under a
  // runtime that can't tell us a file's size, a file that shrank changes no
  // entry. There only the count tells of a flush that came after the page was
  // touched above.
  LOCK(&m->system->arm_lock);
  if (flushes == m->system->arm_flushes &&
      !((LoadLeafPte(m->system, va) ^ pte) & ~PAGE_LOCKS)) {
    a64_bind_page(va, page, (stop->access == A64_EXEC ? A64_EXEC
                             : prot & (A64_READ | A64_WRITE)) | share << 8);
  } else {
    atomic_store_explicit(&m->invalidated, true, memory_order_relaxed);
  }
  UNLOCK(&m->system->arm_lock);
  return true;
}

// The CPU core has no clock, so MRS of the virtual counter or its frequency
// stops there as an undefined instruction, and is emulated here as Linux
// emulates it on hardware that traps these registers. The counter is the
// monotonic clock in nanoseconds, so the frequency it declares is 1 GHz.
static bool ReadCounter(struct Machine *m, const A64Stop *stop) {
  u32 reg = stop->instruction & 31;
  u64 value;
  if ((stop->instruction & ~31u) == 0xd53be000) {  // CNTFRQ_EL0
    value = 1000000000;
  } else if ((stop->instruction & ~31u) == 0xd53be040) {  // CNTVCT_EL0
    struct timespec now = GetMonotonic();
    value = now.tv_sec * 1000000000ull + now.tv_nsec;
  } else {
    return false;
  }
  if (reg != 31) m->arm.x[reg] = value;
  m->arm.pc = stop->pc + 4;
  return true;
}

static void Step(struct Machine *m) {
  if (atomic_load_explicit(&m->attention, memory_order_acquire))
    CheckForSignals(m);
  bool unloaded = false;
  LOCK(&m->system->mmap_lock);
  LOCK(&m->system->arm_lock);
  A64Stop stop = a64_run(&m->arm, 16384);
  UNLOCK(&m->system->arm_lock);
  if (stop.reason == A64_FAULT && stop.signo == 11 && stop.access &&
      Refill(m, &stop, &unloaded)) stop.reason = A64_BUDGET;
  UNLOCK(&m->system->mmap_lock);
  if (unloaded) {
    if (LoadFilePage(m, stop.address & -4096ull)) {
      stop.reason = A64_BUDGET;
    } else if (m->segvcode & kSegvBus) {
      stop.signo = SIGBUS_LINUX;
      stop.si_code = m->segvcode & ~kSegvBus;
    } else {
      stop.si_code = m->segvcode;
    }
  }
  if (stop.reason == A64_FAULT && stop.signo == SIGILL_LINUX &&
      ReadCounter(m, &stop)) stop.reason = A64_BUDGET;
  m->ip = m->arm.pc;
  if (stop.reason == A64_SVC) {
    // The core runs up to 16,384 steps between two looks for signals. One that
    // came meanwhile is taken before the call, or the call could wait for what
    // the handler was to bring (firebox#28J). The frame resumes at the SVC. A
    // look takes one signal, and one that is ignored must not hide the next. The
    // flag may stay up, so only signals that are due make it look again.
    if (atomic_load_explicit(&m->attention, memory_order_acquire)) {
      m->ip = m->arm.pc = stop.pc;
      do CheckForSignals(m);
      while (m->arm.pc == stop.pc && DueSignals(m));
      if (m->arm.pc != stop.pc) return;
      m->ip = m->arm.pc = stop.pc + 4;
    }
    Service(m);
  } else if (stop.reason == A64_FAULT) {
    m->faultaddr = stop.address;
    if (stop.signo == SIGSEGV_LINUX ||
        (stop.signo == SIGBUS_LINUX && stop.si_code == BUS_ADRERR_LINUX))
      m->esr = (stop.access == A64_EXEC ? 0x82000000 : 0x92000000) |
               (stop.access == A64_WRITE ? 64 : 0) |
               (stop.signo == SIGSEGV_LINUX && stop.si_code == 2 ? 15 : 7);
    if (stop.signo == SIGBUS_LINUX && stop.si_code == 1)
      m->esr = 0x92000021 | (stop.access == A64_WRITE ? 64 : 0);
    // a program that handles SIGILL, as one that probes the CPU does, must
    // not find a line in its output that Linux doesn't print
    if (FLAG_strace || (stop.signo == SIGILL_LINUX &&
                        m->system->hands[SIGILL_LINUX - 1].handler <= 1))
      fprintf(stderr, "a64 signal %d pc=%" PRIx64 " addr=%" PRIx64
              " insn=%08x\n", stop.signo, stop.pc, stop.address, stop.instruction);
    DeliverSignalToUser(m, stop.signo, stop.si_code);
  }
}

static void Run(struct Machine *m) {
  g_machine = m;
  if (sigsetjmp(m->onhalt, 1)) {  // from the touch in Refill
    UNLOCK(&m->system->mmap_lock);
    m->ip = m->arm.pc;
    m->canhalt = false;
    DeliverSignalToUser(m, SIGBUS_LINUX, BUS_ADRERR_LINUX);
  }
  m->canhalt = false;
  for (;;) Step(m);
}

const struct OsAbi kArm64Abi = {
    .memory = &kPagedMemory,
    .task_size = 0x7ffffffff000,
    .decode = Decode,
    .result = Result,
    .stack = Stack,
    .set_stack = SetStack,
    .set_tls = SetTls,
    .clone_args = CloneArgs,
    .after_fork = AfterFork,
    .run_thread = Run,
    .arch_prctl = Unsupported,
    .cpu_prctl = Unsupported,
    .machine = "aarch64",
    .entry = Entry,
    .auxv = Auxv,
    .put_stat = PutStat,
    .peek_stat = PeekStat,
    .peek_action = GetAction,
    .action_flags = SA_RESTORER_LINUX,
    .action_size = 32,
    .get_action = GetAction,
    .put_action = PutAction,
    .validate_handler = Validate,
    .put_info = PutInfo,
    .deliver = Deliver,
    .restore = Restore,
    .minsigstksz = 5120,
    .event_size = 16,
    .event_data = 8,
};
#endif
