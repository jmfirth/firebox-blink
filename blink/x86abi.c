/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2022 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "blink/x86abi.h"

#include <inttypes.h>
#include <string.h>
#include <sys/mman.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/endian.h"
#include "blink/errno.h"
#include "blink/flags.h"
#include "blink/ldbl.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/macros.h"
#include "blink/osmemory.h"
#include "blink/signal.h"
#include "blink/stats.h"
#include "blink/syscall.h"
#include "blink/threadedcode.h"
#include "blink/util.h"
#include "blink/xlat.h"

// The exit of a call that claimed a signal: Linux's do_signal. The result is
// in rax by now, and the handler's frame saves it as it stands, unless the
// call ended with EINTR, may be restarted and the handler has SA_RESTART.
// Then the frame resumes at the SYSCALL with its number back in rax, so the
// guest itself makes the call again, with whatever the handler left there. If
// no handler is due after all (its disposition changed meanwhile) an
// interrupted call simply runs again. A temporary mask stays in force until
// the handler is entered and the frame holds the caller's mask.
//
// x86 handlers used to run to their sigreturn inside the call. A handler that
// left with siglongjmp then left the call behind, holding its page locks, and
// a later signal's sigreturn went on in it in place of whatever the program
// was calling by then (firebox#TC6).
static void X86Finish(struct Machine* m) {
  bool eintr = !m->interrupted && Get64(m->ax) == (u64)-EINTR_LINUX;
  m->sigclaimed = false;
  m->restartable = eintr && m->restartable;
  int delivered = SettleSignals(m, false);
  m->restartable = false;
  if (!delivered && eintr) {
    Put64(m->ax, m->sysnum);
    m->ip -= kSyscallLength;
  }
  if (m->tempmask) {
    m->sigmask = m->savedmask;
    m->tempmask = false;
  }
  CheckUnmasked(m);
}

void OpSyscall(P) {
  struct OsCall call = {
      Get64(m->ax),
      {Get64(m->di), Get64(m->si), Get64(m->dx), Get64(m->r10), Get64(m->r8),
       Get64(m->r9)},
  };
  m->sysnum = call.number;
  m->sigclaimed = m->restartable = false;
  OsSyscall(m, &call, m->system->abi);
  if (m->sigclaimed) X86Finish(m);
}

static enum OsService X86Decode(u64 number) {
  // Blink historically masks the number only AFTER the vDSO fast path.
  if (number != kOs_clock_gettime && (number & 0xfff) == kOs_clock_gettime)
    return kOs_unknown;
  return (enum OsService)(number & 0xfff);
}

static void X86Result(struct Machine* m, u64 value) {
  Put64(m->ax, value);
}

static u64 X86Stack(struct Machine* m) {
  return Read64(m->sp);
}

static void X86SetStack(struct Machine* m, u64 sp) {
  Put64(m->sp, sp);
}

static void X86SetTls(struct Machine* m, u64 tls) {
  m->fs.base = tls;
}

static void X86CloneArgs(u64* ctid, u64* tls) {
  // x86-64 already supplies child_tid before TLS.
}

static void X86AfterFork(struct Machine* m) {
  /* firebox#FSZ: this Machine's Tier-2 translations are funcrefs in the
   * PARENT instance's `fbx_t2_table`.  A fork child is a new instance: under
   * a static link wasmer regrows the table and firebox refills it with
   * bailout stubs (#7MX), but under a dynamic link (Route C) the linker
   * rebuilds the child from scratch and the table comes back EMPTY, so an
   * inherited index traps out of bounds.  Drop the map; hot blocks simply
   * re-escalate in the child against its own table. */
  FbxT2StateFree(m);
#ifdef __CYGWIN__
  // Cygwin doesn't seem to properly set the PROT_EXEC
  // protection for JIT blocks after forking.
  FixJitProtection(&m->system->jit);
#endif
}

static void X86Entry(struct Machine* m, i64 dx) {
  /* FIREBOX-535: Linux entry ABI requires %rdx=0 for static binaries
   * (kernel zeros it; ld.so sets it to rtld_fini only for dynamic).
   * Cosmopolitan libc instead reads __program_executable_name from %rdx
   * (Justine's `f96cdbe` 2024-01: "Pass __program_executable_name to
   * cosmo libc"). Blink unconditionally storing dx=&prog_string broke
   * EVERY glibc-static binary's atexit chain: glibc's _start saves rdx
   * to r9, __libc_start_main treats r9 as rtld_fini, and the non-NULL
   * pointer is registered via __cxa_atexit -> on exit, the mangled
   * function pointer demangles to the argv[0] string address, and
   * `call *%rax` faults on the `das` byte of the path. Repro:
   * `echo 'int main(){return 0;}' > t.c && gcc -static -o t t.c &&
   *  firebox run rust -- bash -c '/t; echo $?'` -> EXIT=139.
   * Gate on iscosmo so the Cosmo extension keeps working for APE
   * binaries (MZqFpD/jartsr) while plain ELFs (glibc/musl static) get
   * the Linux-correct ABI. See work/tasks/535-*. */
  if (m->system->iscosmo) {
    Write64(m->dx, dx);
  } else {
    Write64(m->dx, 0);
  }
  Write64(m->di, 0); /* or ape detects freebsd */
}

static size_t X86Auxv(struct Machine* m, i64* pairs) {
  // No AT_PLATFORM or HWCAP entries in Blink's initial stack.
  return 0;
}

static int SysPrctlGetTsc(struct Machine* m, i64 arg2) {
  u8 word[4];
  Write32(word, m->traprdtsc ? PR_TSC_SIGSEGV_LINUX : PR_TSC_ENABLE_LINUX);
  return OsCopyOut(m, arg2, word, sizeof(word));
}

static int SysPrctlSetTsc(struct Machine* m, i64 arg2) {
  switch (arg2) {
    case PR_TSC_ENABLE_LINUX:
      m->traprdtsc = false;
      return 0;
    case PR_TSC_SIGSEGV_LINUX:
      m->traprdtsc = true;
      return 0;
    default:
      return einval();
  }
}

static int X86Prctl(struct Machine* m, int op, i64 arg) {
  switch (op) {
    case PR_GET_TSC_LINUX:
      return SysPrctlGetTsc(m, arg);
    case PR_SET_TSC_LINUX:
      return SysPrctlSetTsc(m, arg);
    default:
      LOGF("unsupported %s op %#x", "prctl", op);
      return einval();
  }
}

static int X86ArchPrctl(struct Machine* m, int op, i64 addr) {
#ifndef DISABLE_NONPOSIX
  u8 buf[8];
#endif
  switch (op) {
    case ARCH_SET_FS_LINUX:
      m->fs.base = addr;
      return 0;
#ifndef DISABLE_NONPOSIX
    case ARCH_SET_GS_LINUX:
      m->gs.base = addr;
      return 0;
    case ARCH_GET_FS_LINUX:
      Write64(buf, m->fs.base);
      return OsCopyOut(m, addr, buf, 8);
    case ARCH_GET_GS_LINUX:
      Write64(buf, m->gs.base);
      return OsCopyOut(m, addr, buf, 8);
    case ARCH_GET_CPUID_LINUX:
      return !m->trapcpuid;
    case ARCH_SET_CPUID_LINUX:
      m->trapcpuid = !addr;
      return 0;
#endif
    default:
      LOGF("unsupported %s op %#x", "arch_prctl", op);
      return einval();
  }
}

static int X86PutStat(struct Machine* m, i64 addr, const struct stat* src) {
  struct stat_linux buf, *dst = &buf;
  Write64(dst->dev, src->st_dev);
  Write64(dst->ino, src->st_ino);
  Write64(dst->nlink, src->st_nlink);
  Write32(dst->mode, src->st_mode);
  Write32(dst->uid, src->st_uid);
  Write32(dst->gid, src->st_gid);
  Write32(dst->pad_, 0);
  Write64(dst->rdev, src->st_rdev);
  Write64(dst->size, src->st_size);
  Write64(dst->blksize, src->st_blksize);
  Write64(dst->blocks, src->st_blocks);
  Write64(dst->atim.sec, src->st_atim.tv_sec);
  Write64(dst->atim.nsec, src->st_atim.tv_nsec);
  Write64(dst->mtim.sec, src->st_mtim.tv_sec);
  Write64(dst->mtim.nsec, src->st_mtim.tv_nsec);
  Write64(dst->ctim.sec, src->st_ctim.tv_sec);
  Write64(dst->ctim.nsec, src->st_ctim.tv_nsec);
  return OsCopyOut(m, addr, dst, sizeof(*dst));
}

static int X86PeekStat(struct Machine* m, i64 addr, struct OsStat* st) {
  const struct stat_linux* g = OsRead(m, addr, sizeof(*g));
  if (!g) return -1;
  st->size = Read64(g->size);
  st->blocks = Read64(g->blocks);
  st->nlink = Read64(g->nlink);
  st->dev = Read64(g->dev);
  st->ino = Read64(g->ino);
  st->rdev = Read64(g->rdev);
  st->blksize = Read64(g->blksize);
  st->mode = Read32(g->mode);
  st->uid = Read32(g->uid);
  st->gid = Read32(g->gid);
  return 0;
}

static void X86DecodeAction(struct OsAction* a,
                            const struct sigaction_linux* sa) {
  a->handler = Read64(sa->handler);
  a->flags = Read64(sa->flags);
  a->restorer = Read64(sa->restorer);
  a->mask = Read64(sa->mask);
}

static int X86PeekAction(struct Machine* m, i64 addr, struct OsAction* a) {
  const struct sigaction_linux* sa = OsRead(m, addr, sizeof(*sa));
  if (!sa) return -1;
  X86DecodeAction(a, sa);
  return 0;
}

static int X86GetAction(struct Machine* m, i64 addr, struct OsAction* a) {
  struct sigaction_linux sa;
  if (OsCopyIn(m, &sa, addr, sizeof(sa)) == -1) return -1;
  X86DecodeAction(a, &sa);
  return 0;
}

static int X86PutAction(struct Machine* m, i64 addr, const struct OsAction* a) {
  struct sigaction_linux sa;
  Write64(sa.handler, a->handler);
  Write64(sa.flags, a->flags);
  Write64(sa.restorer, a->restorer);
  Write64(sa.mask, a->mask);
  return OsCopyOut(m, addr, &sa, sizeof(sa));
}

static int X86ValidateHandler(struct Machine* m, const struct OsAction* a) {
  if (!(a->flags & SA_RESTORER_LINUX)) {
    LOGF("sigaction() flags missing SA_RESTORER");
    return einval();
  }
  if (!OsValid(m, a->restorer, 1, PROT_EXEC)) {
    LOGF("sigaction() SA_RESTORER at %" PRIx64 " isn't executable",
         a->restorer);
    return -1;
  }
  return 0;
}

static void X86Info(struct siginfo_linux* p, int sig,
                    const struct SigInfo* si) {
  memset(p, 0, sizeof(*p));
  Write32(p->signo, sig);
  Write32(p->errno_, si->err);
  Write32(p->code, si->code);
  Write32(p->pid, si->pid);
  Write32(p->uid, si->uid);
  Write64(p->value, si->value);
}

static int X86PutInfo(struct Machine* m, i64 addr, int sig,
                      const struct SigInfo* si) {
  struct siginfo_linux info;
  X86Info(&info, sig, si);
  return OsCopyOut(m, addr, &info, sizeof(info));
}

// Linux's rt_sigframe, in its order. Unwinders know it: libgcc and the C
// library's own unwind entry for the restorer find the interrupted registers
// at a fixed distance above the return address, in the ucontext. With the
// siginfo in between (firebox#JCB) they read the siginfo as registers, so a
// C++ exception, a backtrace or glibc's pthread_cancel out of a handler
// crashed or ended the program.
struct SignalFrame {
  u8 ret[8];
  struct ucontext_linux uc;
  struct siginfo_linux si;
  struct fpstate_linux fp;
};

static void X86Deliver(struct Machine* m, int sig, const struct SigInfo* si) {
  u64 sp;
  struct SignalFrame sf;
  // A call that will run again is shown to its handler as Linux shows it:
  // about to run, at the SYSCALL with its number in rax. musl's cancel
  // handler asks that of rip (firebox#TC6). It saw the address after the
  // SYSCALL, took the call for finished, and the thread went back to sleep.
  bool again = m->restartable &&
               (m->system->hands[sig - 1].flags & SA_RESTART_LINUX);
  m->restartable = false;
  if (IsMakingPath(g_machine)) AbandonPath(g_machine);
  memset(&sf, 0, sizeof(sf));
  // capture the current state of the machine
  X86Info(&sf.si, sig, si);
  // a fault carries its address; a sent one (si_code <= 0: SI_USER,
  // SI_TKILL, SI_QUEUE) carries its sender, as on arm64 (firebox#NA6)
  if (si->code > 0 && (sig == SIGILL_LINUX ||   //
                       sig == SIGFPE_LINUX ||   //
                       sig == SIGSEGV_LINUX ||  //
                       sig == SIGBUS_LINUX ||   //
                       sig == SIGTRAP_LINUX)) {
    Write64(sf.si.addr, m->faultaddr);
    SYS_LOGF("delivering %s {.si_code = %d, .si_addr = %#" PRIx64 "}",
             DescribeSignal(sig), si->code, m->faultaddr);
  } else {
    SYS_LOGF("delivering %s, {.si_code = %d}", DescribeSignal(sig), si->code);
    if (sig == SIGTRAP_LINUX) {
      Write64(sf.uc.trapno, m->trapno);
    }
  }
  // a call's temporary mask is over once its handler runs (PushSigmask)
  Write64(sf.uc.sigmask, m->tempmask ? m->savedmask : m->sigmask);
  m->tempmask = false;
  memcpy(sf.uc.r8, m->r8, 8);
  memcpy(sf.uc.r9, m->r9, 8);
  memcpy(sf.uc.r10, m->r10, 8);
  memcpy(sf.uc.r11, m->r11, 8);
  memcpy(sf.uc.r12, m->r12, 8);
  memcpy(sf.uc.r13, m->r13, 8);
  memcpy(sf.uc.r14, m->r14, 8);
  memcpy(sf.uc.r15, m->r15, 8);
  memcpy(sf.uc.rdi, m->di, 8);
  memcpy(sf.uc.rsi, m->si, 8);
  memcpy(sf.uc.rbp, m->bp, 8);
  memcpy(sf.uc.rbx, m->bx, 8);
  memcpy(sf.uc.rdx, m->dx, 8);
  memcpy(sf.uc.rax, m->ax, 8);
  memcpy(sf.uc.rcx, m->cx, 8);
  memcpy(sf.uc.rsp, m->sp, 8);
  Write64(sf.uc.rip, m->ip);
  if (again) {
    Write64(sf.uc.rax, m->sysnum);
    Write64(sf.uc.rip, m->ip - kSyscallLength);
  }
  /* firebox#KPA (found by its signal-frame differential): the frame holds
   * the architectural EFLAGS, as PUSHF builds them, not blink's internal
   * word, whose PF bit is stale (parity lives lazily in bits 24..31). */
  Write64(sf.uc.eflags, ExportFlags(m->flags) & 0xFCFFFF);
  Write16(sf.fp.cwd, m->fpu.cw);
#ifndef DISABLE_X87
  Write16(sf.fp.swd, m->fpu.sw);
  Write16(sf.fp.ftw, m->fpu.tw);
  Write16(sf.fp.fop, m->fpu.op);
  Write64(sf.fp.rip, m->fpu.ip);
  Write64(sf.fp.rdp, m->fpu.dp);
  {
    int i;
    for (i = 0; i < 8; ++i) {
      SerializeLdbl(sf.fp.st[i], m->fpu.st[i]);
    }
  }
#endif
  memcpy(sf.fp.xmm, m->xmm, sizeof(sf.fp.xmm));
  // set the thread signal mask to the one specified by the signal
  // handler. by default, the signal being delivered will be added
  // within the mask unless the guest program specifies SA_NODEFER
  m->sigmask |= m->system->hands[sig - 1].mask;
  if (~m->system->hands[sig - 1].flags & SA_NODEFER_LINUX) {
    m->sigmask |= (u64)1 << (sig - 1);
  }
  SIG_LOGF("sigmask deliver %" PRIx64, m->sigmask);
  // if the guest setup a sigaltstack() and the signal handler used
  // SA_ONSTACK then use that alternative stack for signal handling
  // otherwise use the current stack, and do not touch the red zone
  // because gcc assumes that it owns the 128 bytes underneath rsp.
  // A handler already running on the alternate stack keeps using it below
  // its own frame, as Linux's get_sigframe does (firebox#NA6): restarting at
  // the top let a nested SA_NODEFER signal overwrite the outer frame.
  if ((m->system->hands[sig - 1].flags & SA_ONSTACK_LINUX) &&
      !(Read32(m->sigaltstack.flags) & SS_DISABLE_LINUX) &&
      !(Read64(m->sp) - Read64(m->sigaltstack.sp) <
        Read64(m->sigaltstack.size))) {
    sp = Read64(m->sigaltstack.sp) + Read64(m->sigaltstack.size);
    if (Read32(m->sigaltstack.flags) & SS_AUTODISARM_LINUX) {
      Write32(m->sigaltstack.flags,
              Read32(m->sigaltstack.flags) & ~SS_AUTODISARM_LINUX);
    }
  } else {
    sp = Read64(m->sp);
    sp -= kRedzoneSize;
  }
  // put signal and machine state on the stack. the guest may change
  // these values to edit the program's non-signal handler cpu state
  _Static_assert(!(sizeof(struct siginfo_linux) & 15), "");
  _Static_assert(!(sizeof(struct fpstate_linux) & 15), "");
  _Static_assert(!(sizeof(struct ucontext_linux) & 15), "");
  _Static_assert((sizeof(struct SignalFrame) & 15) == 8, "");
  sp = ROUNDDOWN(sp, 16);
  sp -= sizeof(sf);
  unassert((sp & 15) == 8);
  SIG_LOGF("restorer is %" PRIx64, m->system->hands[sig - 1].restorer);
  Write64(sf.ret, m->system->hands[sig - 1].restorer);
  Write64(sf.uc.fpstate, sp + offsetof(struct SignalFrame, fp));
  SIG_LOGF("delivering signal @ %" PRIx64, sp);
  if (OsCopyOut(m, sp, &sf, sizeof(sf)) == -1) {
    LOGF("stack overflow delivering signal");
    TerminateSignal(m, SIGSEGV_LINUX, m->segvcode);
  }
  // finally, call the signal handler using the sigaction arguments
  Put64(m->sp, sp);
  Put64(m->di, sig);
  Put64(m->si, sp + offsetof(struct SignalFrame, si));
  Put64(m->dx, sp + offsetof(struct SignalFrame, uc));
  SIG_LOGF("handler is %" PRIx64, m->system->hands[sig - 1].handler);
  m->ip = m->system->hands[sig - 1].handler;
  /* firebox#KPA (review): Linux enters the handler with DF, TF and RF
   * clear (setup_rt_frame), so its string operations run forwards even when
   * the signal arrived between STD and CLD.  The frame keeps the old value. */
  m->flags &= ~(1u << FLAGS_DF | 1u << FLAGS_TF | 1u << FLAGS_RF);
}

static void X86Restore(struct Machine* m) {
  struct SignalFrame sf;
  // when the guest returns from the signal handler, it'll call a
  // pointer to the sa_restorer trampoline which is assumed to be
  //
  //   __restore_rt:
  //     mov $15,%rax
  //     syscall
  //
  // which doesn't change SP, thus we can restore the SignalFrame
  // and load any change that the guest made to the machine state
  SYS_LOGF("rt_sigreturn(%#" PRIx64 ")", Read64(m->sp) - 8);
  unassert(!OsCopyIn(m, &sf, Read64(m->sp) - 8, sizeof(sf)));
  m->ip = Read64(sf.uc.rip);
  /* firebox#KPA: the inverse of the export, restricted (review) to what
   * Linux's restore_sigcontext lets a handler change, FIX_EFLAGS: AC OF DF
   * TF SF ZF AF PF CF RF.  IF, IOPL, NT and ID keep their current values. */
  {
    u64 fix = 1u << FLAGS_AC | 1u << FLAGS_OF | 1u << FLAGS_DF |
              1u << FLAGS_TF | 1u << FLAGS_SF | 1u << FLAGS_ZF |
              1u << FLAGS_AF | 1u << FLAGS_PF | 1u << FLAGS_CF | 1u << FLAGS_RF;
    ImportFlags(m,
                (ExportFlags(m->flags) & ~fix) | (Read64(sf.uc.eflags) & fix));
  }
  m->sigmask = Read64(sf.uc.sigmask);
  SIG_LOGF("sigmask restore %" PRIx64, m->sigmask);
  RouteSharedSignals(m);  // firebox#MQ8: the restored mask may unblock one
  memcpy(m->r8, sf.uc.r8, 8);
  memcpy(m->r9, sf.uc.r9, 8);
  memcpy(m->r10, sf.uc.r10, 8);
  memcpy(m->r11, sf.uc.r11, 8);
  memcpy(m->r12, sf.uc.r12, 8);
  memcpy(m->r13, sf.uc.r13, 8);
  memcpy(m->r14, sf.uc.r14, 8);
  memcpy(m->r15, sf.uc.r15, 8);
  memcpy(m->di, sf.uc.rdi, 8);
  memcpy(m->si, sf.uc.rsi, 8);
  memcpy(m->bp, sf.uc.rbp, 8);
  memcpy(m->bx, sf.uc.rbx, 8);
  memcpy(m->dx, sf.uc.rdx, 8);
  memcpy(m->ax, sf.uc.rax, 8);
  memcpy(m->cx, sf.uc.rcx, 8);
  m->fpu.cw = Read16(sf.fp.cwd);
  memcpy(m->sp, sf.uc.rsp, 8);
#ifndef DISABLE_X87
  m->fpu.sw = Read16(sf.fp.swd);
  m->fpu.tw = Read16(sf.fp.ftw);
  m->fpu.op = Read16(sf.fp.fop);
  m->fpu.ip = Read64(sf.fp.rip);
  m->fpu.dp = Read64(sf.fp.rdp);
  {
    int i;
    for (i = 0; i < 8; ++i) {
      m->fpu.st[i] = DeserializeLdbl(sf.fp.st[i]);
    }
  }
#endif
  memcpy(m->xmm, sf.fp.xmm, sizeof(sf.fp.xmm));
  atomic_store_explicit(&m->attention, true, memory_order_release);
}

const struct OsAbi kX86Abi = {
    .memory = &kPagedMemory,
    .task_size = 0x7ffffffff000,
    .decode = X86Decode,
    .result = X86Result,
    .stack = X86Stack,
    .set_stack = X86SetStack,
    .set_tls = X86SetTls,
    .clone_args = X86CloneArgs,
    .after_fork = X86AfterFork,
    .run_thread = Blink,
    .arch_prctl = X86ArchPrctl,
    .cpu_prctl = X86Prctl,
    .machine = "x86_64",
    .entry = X86Entry,
    .auxv = X86Auxv,
    .put_stat = X86PutStat,
    .peek_stat = X86PeekStat,
    .peek_action = X86PeekAction,
    .action_flags = SA_RESTORER_LINUX,
    .action_size = sizeof(struct sigaction_linux),
    .get_action = X86GetAction,
    .put_action = X86PutAction,
    .validate_handler = X86ValidateHandler,
    .put_info = X86PutInfo,
    .deliver = X86Deliver,
    .restore = X86Restore,
    .minsigstksz = MINSIGSTKSZ_LINUX,
    .event_size = sizeof(struct epoll_event_linux),
    .event_data = offsetof(struct epoll_event_linux, data),
};
