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
#include "blink/syscall.h"
#include "blink/osmemory.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __wasm__
#include <wasi/api.h>
#include <wasi/libc.h>
#endif

#include "blink/ancillary.h"
#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/bitscan.h"
#include "blink/bus.h"
#include "blink/case.h"
#include "blink/checked.h"
#include "blink/debug.h"
#include "blink/endian.h"
#include "blink/fdevent.h"
#include "blink/errno.h"
#include "blink/flag.h"
#include "blink/iovs.h"
#include "blink/limits.h"
#include "blink/linux.h"
#include "blink/loader.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/macros.h"
#include "blink/map.h"
#include "blink/ndelay.h"
#include "blink/overlays.h"
#include "blink/pml4t.h"
#include "blink/preadv.h"
#include "blink/random.h"
#include "blink/signal.h"
#include "blink/stats.h"
#include "blink/strace.h"
#include "blink/swap.h"
#include "blink/thread.h"
#include "blink/timespec.h"
#include "blink/util.h"
#include "blink/vfs.h"
#include "blink/xlat.h"

#if defined(__linux) || defined(HAVE_PRCTL)
#include <sys/prctl.h>
#endif

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#endif

#ifdef __HAIKU__
#include <OS.h>
#include <sys/sockio.h>
#endif

#ifdef HAVE_SCHED_H
#include <sched.h>
#endif

#ifdef HAVE_EPOLL_PWAIT1
#include <sys/epoll.h>
#endif

#ifdef HAVE_SYS_MOUNT_H
#include <sys/mount.h>
#endif

#ifdef SO_LINGER_SEC
#define SO_LINGER_ SO_LINGER_SEC
#else
#define SO_LINGER_ SO_LINGER
#endif

#define SYSARGS0
#define SYSARGS1 , args[0]
#define SYSARGS2 , args[0], args[1]
#define SYSARGS3 , args[0], args[1], args[2]
#define SYSARGS4 , args[0], args[1], args[2], args[3]
#define SYSARGS5 , args[0], args[1], args[2], args[3], args[4]
#define SYSARGS6 , args[0], args[1], args[2], args[3], args[4], args[5]

#define SYSCALL(arity, name, func, signature)                          \
  case kOs_##name:                                                    \
    if (STRACE && FLAG_strace >= (signature)[0]) {                    \
      Strace(m, #name, true, &(signature)[1] SYSARGS##arity);          \
    }                                                                 \
    result = func(m SYSARGS##arity);                                  \
    if (STRACE && FLAG_strace) {                                      \
      Strace(m, #name, false, &(signature)[1], result SYSARGS##arity); \
    }                                                                 \
    break

char *g_blink_path;
bool FLAG_statistics;

// delegate to work around function pointer errors, b/c
// old musl toolchains using `int ioctl(int, int, ...)`
static int SystemIoctl(int fd, unsigned long request, ...) {
  va_list va;
  uintptr_t arg;
  va_start(va, request);
  arg = va_arg(va, uintptr_t);
  va_end(va);
  return VfsIoctl(fd, request, (void *)arg);
}

#ifdef __EMSCRIPTEN__
// If this runs on the main thread, the browser is blocked until we return
// back to the main loop. Yield regularly when the process waits for some
// user input.

int em_poll(struct pollfd *fds, nfds_t nfds, int timeout) {
  int ret = VfsPoll(fds, nfds, timeout);
  if (ret == 0) emscripten_sleep(50);
  return ret;
}

ssize_t em_readv(int fd, const struct iovec *iov, int iovcnt) {
  // Handle blocking reads by waiting for POLLIN
  if ((VfsFcntl(fd, F_GETFL, 0) & O_NONBLOCK) == 0) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    while (em_poll(&pfd, 1, 50) == 0) {
    }
  }
  size_t ret = VfsReadv(fd, iov, iovcnt);
  if (ret == -1 && errno == EAGAIN) emscripten_sleep(50);
  return ret;
}
#endif

static int my_tcgetwinsize(int fd, struct winsize *ws) {
  return VfsIoctl(fd, TIOCGWINSZ, (void *)ws);
}

static int my_tcsetwinsize(int fd, const struct winsize *ws) {
  return VfsIoctl(fd, TIOCSWINSZ, (void *)ws);
}

const struct FdCb kFdCbHost = {
    .close = VfsClose,
#ifdef __EMSCRIPTEN__
    .readv = em_readv,
#else
    .readv = VfsReadv,
#endif
    .writev = VfsWritev,
#ifdef __EMSCRIPTEN__
    .poll = em_poll,
#else
    .poll = VfsPoll,
#endif
    .tcgetattr = VfsTcgetattr,
    .tcsetattr = VfsTcsetattr,
    .tcgetwinsize = my_tcgetwinsize,
    .tcsetwinsize = my_tcsetwinsize,
};

struct Fd *GetAndLockFd(struct Machine *m, int fildes) {
  struct Fd *fd;
  do {
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, fildes))) atomic_fetch_add(&fd->refs, 1);
    UNLOCK(&m->system->fds.lock);
    // Not under fds.lock, since who has it may be waiting for the host. If the
    // record was closed meanwhile, dup2 may have put another in its place.
  } while (fd && !LockFd(fd));
  return fd;
}

int GetDirFildes(int fildes) {
  if (fildes == AT_FDCWD_LINUX) return AT_FDCWD;
  return fildes;
}

const char *GetDirFildesPath(struct System *s, int fildes) {
  struct Fd *fd;
  if (fildes == AT_FDCWD_LINUX) return ".";
  if ((fd = GetFd(&s->fds, fildes))) return fd->path;
  return 0;
}

// Works through the pending signals until one has a handler, and returns
// it, or 0 when none is left. Signals nothing handles are settled on the
// way: dropped, or fatal. One of those must never be taken for "no handler
// is due" while a handled signal is still pending behind it, so the claim
// inside a call and the delivery at its exit both go through this loop.
// Claiming leaves the handled signal pending. Otherwise it is delivered.
int SettleSignals(struct Machine *m, bool claim) {
  int sig, found = 0;
  do {
    m->claiming = claim;
    sig = ConsumeSignal(m, &found);
    m->claiming = false;
    if (sig) TerminateSignal(m, sig, 0);
  } while (!found && DueSignals(m));
  return found;
}

// A blocking call was interrupted: must it end? Nothing is delivered from in
// here, as nothing is inside a Linux system call: the handler stays pending
// and the call returns, letting go of its page locks, temporary memory and
// queue places. What it returns is its own business. Usually EINTR, but a
// call that already did part of its work reports that (one datagram of two),
// and a futex wait that was woken reports the wake. The ABI delivers at the
// call's exit, where the result is known. It has the guest make the call
// again only if that result is EINTR, the call said it may be restarted and
// the handler has SA_RESTART. Signals with no handler are settled here, so a
// call they interrupt just goes on waiting.
bool CheckInterrupt(struct Machine *m, bool restartable) {
  // firebox#MQ8: another thread is running exit_group (or execve, or a fatal
  // signal) and has asked this one to die: KillOtherThreads sets m->killed and
  // interrupts the host call with SIGSYS. The blocking call must give up here,
  // whatever guest signals are pending, so the thread returns to the dispatch
  // loop, which sees m->killed and exits it. Every EINTR-retry loop
  // (INTERRUPTIBLE, RESTARTABLE, NORESTART, nanosleep's own) asks this
  // function, so answering here covers them all. Before, a thread in
  // nanosleep went straight back to sleep, ignored all ten SIGSYS tries, was
  // SIGKILLed while holding a guest page lock, and the exiting thread then
  // died on that lock in FreeSystem: exit status 139 instead of the guest's.
  if (atomic_load_explicit(&m->killed, memory_order_acquire)) {
    m->system->abi->result(m, -EINTR_LINUX);
    errno = EINTR;
    m->interrupted = true;
    return true;
  }
  RouteSharedSignals(m);  // firebox#MQ8: one may be for this thread
  if (!m->sigclaimed) {
    if (!SettleSignals(m, true)) return false;
    m->sigclaimed = true;
  }
  m->restartable = restartable;
  errno = EINTR;
  return true;
}

// The table an operation looks in. A private futex belongs to one process:
// a forked child has its own memory at the same addresses, and one table for
// both let a wake in one take a sleeper in the other for its own. Futexes in
// memory that processes share meet in the bus. (On wasm those never get here,
// see GetSharedFutex.)
static struct Futexes *GetFutexes(i32 op) {
#ifndef __wasm__
  if (!(op & FUTEX_PRIVATE_FLAG_LINUX)) return &g_bus->futexes;
#endif
  return &g_futexes;
}

// What a word is called in its table. On Linux a private operation and one on
// the same word that isn't private don't meet; words are aligned, so the low
// bit is free to tell them apart.
static i64 GetFutexKey(i64 uaddr, i32 op) {
  return uaddr | !!(op & FUTEX_PRIVATE_FLAG_LINUX);
}

static struct Futex *FindFutex(struct Futexes *t, i64 key) {
  struct Dll *e;
  for (e = dll_first(t->active); e; e = dll_next(t->active, e)) {
    if (FUTEX_CONTAINER(e)->key == key) {
      return FUTEX_CONTAINER(e);
    }
  }
  return 0;
}

// Marks up to `count` sleepers of f whose bitset meets `bitset` woken, oldest
// first, and returns how many; f->lock is held.
static int FutexWakeLocked(struct Futex *f, int count, u32 bitset) {
  int n = 0;
  struct Dll *e;
  struct FutexWaiter *w;
  for (e = dll_first(f->queue); e && n < count; e = dll_next(f->queue, e)) {
    w = FUTEX_WAITER_CONTAINER(e);
    if (!w->woken && (w->bitset & bitset)) {
      w->woken = true;
      ++n;
    }
  }
  if (n) unassert(!pthread_cond_broadcast(&f->cond));
  return n;
}

#ifdef __wasm__
// A futex another process can reach (firebox#QF6). Blink's own table names a
// futex by its guest address and belongs to one process, so a wake in another
// process found nobody: the waiter noticed the changed word at its next look,
// up to 50 ms later, and the waker was told that it woke none. The host knows
// which object a word is in, whatever address each process maps it at and
// whether that process is emulated or not. So a wait or a wake without
// FUTEX_PRIVATE_FLAG on a shared mapping is the host's. Everything else stays
// in the table: a private operation and one on the same word that isn't
// private don't meet on Linux either.
//
// The host's wait has no bitset and no requeue. Where either matters, all
// sleepers are woken and look again, which futex(2) allows.

// The host's address of the word if that is so, else null.
static u8 *GetSharedFutex(struct Machine *m, i64 uaddr, i32 op) {
  u8 *mem;
  u64 pte;
  int e = errno;
  if (op & FUTEX_PRIVATE_FLAG_LINUX) return 0;
  if ((mem = OsWord(m, uaddr))) {
    LOCK(&m->system->mmap_lock);
    pte = LoadLeafPte(m->system, uaddr);
    UNLOCK(&m->system->mmap_lock);
    if ((pte & (PAGE_V | PAGE_MUG)) != (PAGE_V | PAGE_MUG)) mem = 0;
  }
  errno = e;
  return mem;
}

static int WakeSharedFutex(u8 *mem, u32 count, u32 bitset) {
  u32 n;
  __wasi_bool_t woken = __WASI_BOOL_FALSE;
  if (bitset != 0xffffffff) count = INT_MAX;
  for (n = 0; n < count; ++n) {
    if (n == kFutexWaiterMax) {
      // sleepers that come back at once would keep us here
      (void)!__wasi_futex_wake_all((u32 *)mem, &woken);
      break;
    }
    if (__wasi_futex_wake((u32 *)mem, &woken) || !woken) break;
  }
  return n;
}

static int WaitSharedFutex(struct Machine *m, u8 *mem, u32 expect,
                           struct timespec deadline, bool restartable) {
  bool slept, woken;
  struct timespec now;
  bool forever = !CompareTime(deadline, GetMaxTime());
  for (slept = woken = false;; slept = true) {
    if (m->killed) return eagain();
    // After a sleep a changed word is a wake, also when a signal came with it:
    // its handler runs at the next look, and the wake isn't lost.
    if (Load32(mem) != expect) return slept ? 0 : eagain();
    if (CheckInterrupt(m, restartable)) return eintr();
    if (woken) return 0;
    if (CompareTime((now = GetTime()), deadline) >= 0) {
      errno = ETIMEDOUT;
      return -1;
    }
    // A signal that comes between the check above and the host's wait isn't
    // lost: the host ends the wait at once if one came since this thread's
    // last wait there. 0 is a wake or a signal.
    woken = !__wasilibc_futex_wait_wasix(
        mem, 0, expect,
        forever ? -1 : ToNanoseconds(SubtractTime(deadline, now)));
  }
}
#endif

static int SysFutexWake(struct Machine *m, i64 uaddr, i32 op, u32 count,
                        u32 bitset) {
  int rc = 0;
  struct Futex *f;
  struct Futexes *t = GetFutexes(op);
  if (!count) return 0;
#ifdef __wasm__
  u8 *mem;
  if ((mem = GetSharedFutex(m, uaddr, op))) {
    return WakeSharedFutex(mem, count, bitset);
  }
#endif
  LOCK(&t->lock);
  if ((f = FindFutex(t, GetFutexKey(uaddr, op)))) {
    LOCK(&f->lock);
  }
  UNLOCK(&t->lock);
  if (f) {
    rc = FutexWakeLocked(f, MIN(count, INT_MAX), bitset);
    UNLOCK(&f->lock);
  }
  THR_LOGF("pid=%d tid=%d woke %d at address %#" PRIx64, m->system->pid,
           m->tid, rc, uaddr);
  return rc;
}

static void ClearChildTid(struct Machine *m) {
#if defined(HAVE_FORK) || defined(HAVE_THREADS)
  _Atomic(int) *ctid;
  if (m->ctid) {
    THR_LOGF("ClearChildTid(%#" PRIx64 ")", m->ctid);
    if ((ctid = (_Atomic(int) *)OsReadWrite(m, m->ctid, sizeof(int)))) {
      atomic_store_explicit(ctid, 0, memory_order_seq_cst);
    } else {
      THR_LOGF("invalid clear child tid address %#" PRIx64, m->ctid);
    }
  }
  if (m->ctid) SysFutexWake(m, m->ctid, 0, INT_MAX, -1);
#endif
}

_Noreturn void SysExitGroup(struct Machine *m, int rc) {
  THR_LOGF("pid=%d tid=%d SysExitGroup", m->system->pid, m->tid);
  ClearChildTid(m);
  if (m->system->isfork) {
#ifndef NDEBUG
    if (FLAG_statistics) {
      PrintStats();
    }
#endif
    THR_LOGF("calling _Exit(%d)", rc);
    _Exit(rc);
  } else {
    THR_LOGF("calling exit(%d)", rc);
    KillOtherThreads(m->system);
#ifdef HAVE_JIT
    DisableJit(&m->system->jit);  // unmapping exec pages is slow
#endif
    if (m->system->trapexit && !m->system->exited) {
      m->system->exited = true;
      m->system->exitcode = rc;
      HaltMachine(m, kMachineExitTrap);
    }
    m->sysdepth = 0;  // or the release would wait for pages we hold ourselves
    CollectPageLocks(m);
    // The host takes the memory back at once. Freeing all of it page by page
    // first took a seventh of `claude --version`.
    ReleaseSharedFiles(m->system);
#ifndef NDEBUG
    if (FLAG_statistics) {
      PrintStats();
    }
#endif
    exit(rc);
  }
}

_Noreturn void SysExit(struct Machine *m, int rc) {
#ifdef HAVE_THREADS
  THR_LOGF("pid=%d tid=%d SysExit", m->system->pid, m->tid);
  if (IsOrphan(m)) {
    SysExitGroup(m, rc);
  } else {
    ClearChildTid(m);
    BlockHostSignals(0);  // the host is to give them to another thread
    FreeMachine(m);
    pthread_exit(0);
  }
#else
  SysExitGroup(m, rc);
#endif
}

static int Fork(struct Machine *m, u64 flags, u64 stack, u64 ctid) {
  int pid, threads, newpid = 0;
  sigset_t oldmask;
  _Atomic(int) *ctid_ptr;
  unassert(!m->path.jb);
#ifdef BLINK_A64
  SnapshotGuestProcs(m);
#endif
  // NOTES ON THE LOCKING TOPOLOGY
  // exec_lock must come before sig_lock (see dup3)
  // exec_lock must come before fds.lock (see dup3)
  // exec_lock must come before fds.lock (see execve)
  // mmap_lock must come before fds.lock (see GetOflags)
  // mmap_lock must come before pagelocks_lock (see FreePage)
  if (m->threaded) {
    LOCK(&m->system->exec_lock);
    LOCK(&m->system->sig_lock);
    LOCK(&m->system->mmap_lock);
#ifdef BLINK_A64
    LOCK(&m->system->arm_lock);
#endif
    LOCK(&m->system->pagelocks_lock);
    LOCK(&m->system->fds.lock);
    LOCK(&m->system->machines_lock);
    LOCK(&g_futexes.lock);
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    LOCK(&g_bus->futexes.lock);
#endif
#ifdef HAVE_JIT
    LOCK(&m->system->jit.lock);
    LockJitPool();
#endif
    // firebox#YZF: process-wide locks another thread may hold when we fork
    // (a page walk on a 32-bit host, a page fault); neither is held while
    // taking any lock above, so they come last. A thread that loads a page of
    // a file takes the page pool's lock.
    LockMappedFiles(m->system);
    LockHostPages();
#if !CAN_64BIT
    LOCK(&g_ptelock);
#endif
    // Nobody takes another of our locks while holding one of these.
    LockFdEvents();
    LockRdrand();
  }
  // A signal may be sent to the child as soon as it exists. The host keeps it
  // until the child has cleared what it inherited from its parent.
  BlockHostSignals(&oldmask);
  pid = fork();
#ifdef __HAIKU__
  // haiku wipes tls after fork() in child
  // https://dev.haiku-os.org/ticket/17896
  if (!pid) g_machine = m;
#endif
  if (m->threaded) {
    UnlockRdrand();
    UnlockFdEvents();
#if !CAN_64BIT
    UNLOCK(&g_ptelock);
#endif
    UnlockHostPages();
    UnlockMappedFiles(m->system);
#ifdef HAVE_JIT
    UnlockJitPool();
    UNLOCK(&m->system->jit.lock);
#endif
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    UNLOCK(&g_bus->futexes.lock);
#endif
    UNLOCK(&g_futexes.lock);
    UNLOCK(&m->system->machines_lock);
    UNLOCK(&m->system->fds.lock);
    UNLOCK(&m->system->pagelocks_lock);
#ifdef BLINK_A64
    UNLOCK(&m->system->arm_lock);
#endif
    UNLOCK(&m->system->mmap_lock);
    UNLOCK(&m->system->sig_lock);
    UNLOCK(&m->system->exec_lock);
  }
#ifdef BLINK_A64
  SettleGuestProcs(m, !pid);
#endif
  if (!pid) {
    newpid = getpid();
    if (stack) {
      m->system->abi->set_stack(m, stack);
    }
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    InitBus();
#else
    // its sleepers are the parent's; without threads it had none
    if (m->threaded) InitFutexes(&g_futexes, false);
#endif
    THR_LOGF("pid=%d tid=%d SysFork -> pid=%d tid=%d",  //
             m->system->pid, m->tid, newpid, newpid);
    m->tid = m->system->pid = newpid;
    m->system->isfork = true;
    ClearPendingSignals(m);  // a fork child starts with none pending
    threads = CountOtherMachines(m->system);
    RemoveOtherThreads(m->system);
    ResetFds(&m->system->fds);
    ResetEventFds();
    if (m->threaded) CloseUnlistedFds(m->system, threads);
    // a vfork child shares its parent's memory on Linux, so the advice
    // about what a child inherits applies only to a real fork
    if (!(flags & CLONE_VM_LINUX)) ApplyForkAdvice(m);
    m->system->lockedcount = m->system->lockfuture = 0;
#ifdef BLINK_A64
    m->system->vm_peak = m->system->vss;
#endif
    m->system->abi->after_fork(m);
    if ((flags & (CLONE_CHILD_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX)) &&
        !(ctid & (sizeof(i32) - 1)) &&
        (ctid_ptr = (_Atomic(i32) *)OsReadWrite(m, ctid, sizeof(i32)))) {
      if (flags & CLONE_CHILD_SETTID_LINUX) {
        atomic_store_explicit(ctid_ptr, Little32(newpid), memory_order_release);
      }
      if (flags & CLONE_CHILD_CLEARTID_LINUX) {
        m->ctid = ctid;
      }
    }
  }
  unassert(!pthread_sigmask(SIG_SETMASK, &oldmask, 0));
  return pid;
}

static int SysFork(struct Machine *m) {
  return Fork(m, 0, 0, 0);
}

static int SysVfork(struct Machine *m) {
  // TODO: Parent should be stopped while child is running.
  return SysFork(m);
}

static void *OnSpawn(void *arg) {
  int rc;
  struct Machine *m = (struct Machine *)arg;
  THR_LOGF("pid=%d tid=%d OnSpawn", m->system->pid, m->tid);
  m->thread = pthread_self();
  g_machine = m;  // for the host's signal handler, from the next line on
  if (!(rc = sigsetjmp(m->onhalt, 1))) {
    m->canhalt = true;
    unassert(!pthread_sigmask(SIG_SETMASK, &m->spawn_sigmask, 0));
  } else if (rc == kMachineFatalSystemSignal) {
    HandleFatalSystemSignal(m, &g_siginfo);
  }
  m->system->abi->run_thread(m);
  return NULL;
}

#ifdef HAVE_THREADS
static int SysSpawn(struct Machine *m, u64 flags, u64 stack, u64 ptid, u64 ctid,
                    u64 tls, u64 func) {
  int tid;
  int err;
  int ignored;
  pthread_t thread;
  unsigned supported;
  unsigned mandatory;
  sigset_t ss, oldss;
  pthread_attr_t attr;
  _Atomic(int) *ptid_ptr;
  _Atomic(int) *ctid_ptr;
  struct Machine *m2 = 0;
  THR_LOGF("pid=%d tid=%d SysSpawn", m->system->pid, m->tid);
  if ((flags & 255) != 0 && (flags & 255) != SIGCHLD_LINUX) {
    LOGF("unsupported clone() signal: %" PRId64, flags & 255);
    return einval();
  }
  flags &= ~255;
  supported = CLONE_THREAD_LINUX | CLONE_VM_LINUX | CLONE_FS_LINUX |
              CLONE_FILES_LINUX | CLONE_SIGHAND_LINUX | CLONE_SETTLS_LINUX |
              CLONE_PARENT_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX |
              CLONE_CHILD_SETTID_LINUX | CLONE_SYSVSEM_LINUX;
  mandatory = CLONE_THREAD_LINUX | CLONE_VM_LINUX | CLONE_FS_LINUX |
              CLONE_FILES_LINUX | CLONE_SIGHAND_LINUX;
  ignored = CLONE_DETACHED_LINUX | CLONE_IO_LINUX;
  flags &= ~ignored;
  if (flags & ~supported) {
    LOGF("unsupported clone() flags: %#" PRIx64, flags & ~supported);
    return einval();
  }
  if ((flags & mandatory) != mandatory) {
    LOGF("missing mandatory clone() thread flags: %#" PRIx64
         " out of %#" PRIx64,
         (flags & mandatory) ^ mandatory, flags);
    return einval();
  }
  if (((flags & CLONE_PARENT_SETTID_LINUX) &&
       ((ptid & (sizeof(int) - 1)) ||
        !OsValid(m, ptid, 4, PROT_READ | PROT_WRITE) ||
        !(ptid_ptr = (_Atomic(int) *)OsWord(m, ptid)))) ||
      ((flags & CLONE_CHILD_SETTID_LINUX) &&
       ((ctid & (sizeof(int) - 1)) ||
        !OsValid(m, ctid, 4, PROT_READ | PROT_WRITE) ||
        !(ctid_ptr = (_Atomic(int) *)OsWord(m, ctid))))) {
    LOGF("bad clone() ptid / ctid pointers: %#" PRIx64, flags);
    return efault();
  }
  m->threaded = true;
  m->system->jit.threaded = true;
  if (!(m2 = NewMachine(m->system, m))) {
    return eagain();
  }
  sigfillset(&ss);
  unassert(!pthread_sigmask(SIG_SETMASK, &ss, &oldss));
  tid = m2->tid;
  if (flags & CLONE_SETTLS_LINUX) {
    m->system->abi->set_tls(m2, tls);
  }
  if (flags & CLONE_CHILD_CLEARTID_LINUX) {
    m2->ctid = ctid;
  }
  if (flags & CLONE_CHILD_SETTID_LINUX) {
    atomic_store_explicit(ctid_ptr, Little32(tid), memory_order_release);
  }
  // Before the thread runs, as on Linux. glibc has its id stored and, at its
  // exit, cleared in the same word. Stored after the start, it could come
  // after the exit, and pthread_join waited for a thread that was gone.
  if (flags & CLONE_PARENT_SETTID_LINUX) {
    atomic_store_explicit(ptid_ptr, Little32(tid), memory_order_release);
  }
  m->system->abi->result(m2, 0);
  m->system->abi->set_stack(m2, stack);
  m2->spawn_sigmask = oldss;
  unassert(!pthread_attr_init(&attr));
  unassert(!pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED));
  err = pthread_create(&thread, &attr, OnSpawn, m2);
  unassert(!pthread_attr_destroy(&attr));
  if (err) {
    FreeMachine(m2);
    unassert(!pthread_sigmask(SIG_SETMASK, &oldss, 0));
    return eagain();
  }
  unassert(!pthread_sigmask(SIG_SETMASK, &oldss, 0));
  return tid;
}
#endif

static bool IsForkOrVfork(u64 flags) {
  u64 supported = CLONE_CHILD_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX;
  return (flags & ~supported) == SIGCHLD_LINUX ||
         (flags & ~supported) ==
             (CLONE_VM_LINUX | CLONE_VFORK_LINUX | SIGCHLD_LINUX);
}

static int SysClone(struct Machine *m, u64 flags, u64 stack, u64 ptid, u64 ctid,
                    u64 tls, u64 func) {
  m->system->abi->clone_args(&ctid, &tls);
  if (IsForkOrVfork(flags)) {
#ifdef HAVE_FORK
    return Fork(m, flags, stack, ctid);
#else
    LOGF("forking support disabled");
    return enosys();
#endif
  }
#ifdef HAVE_THREADS
  return SysSpawn(m, flags, stack, ptid, ctid, tls, func);
#else
  LOGF("threading support disabled");
  return enosys();
#endif
}

// The futex called key, made if need be; the futexes lock is held. A futex
// lives while `waiters` (changed only under the futexes lock) is nonzero.
static struct Futex *GetFutexLocked(struct Futexes *t, i64 key) {
  struct Dll *e;
  struct Futex *f;
  if ((f = FindFutex(t, key))) return f;
  if (!(e = dll_first(t->free))) {
    LOG_ONCE(LOGF("ran out of futexes"));
    enomem();
    return 0;
  }
  dll_remove(&t->free, e);
  f = FUTEX_CONTAINER(e);
  f->waiters = 0;
  f->key = key;
  f->queue = 0;
  dll_make_first(&t->active, &f->elem);
  return f;
}

static void PutFutexLocked(struct Futexes *t, struct Futex *f) {
  if (!--f->waiters) {
    unassert(!f->queue);
    dll_remove(&t->active, &f->elem);
    dll_make_first(&t->free, &f->elem);
  }
}

static int LoadTimespec(struct Machine *m, i64 addr, struct timespec *ts,
                        int prot) {
  const struct timespec_linux *gt;
  if ((gt = (const struct timespec_linux *)m->system->abi->memory->view(
           m, addr, sizeof(*gt), prot))) {
    ts->tv_sec = Read64(gt->sec);
    ts->tv_nsec = Read64(gt->nsec);
    if (0 <= ts->tv_sec && (0 <= ts->tv_nsec && ts->tv_nsec < 1000000000)) {
      return 0;
    } else {
      return einval();
    }
  } else {
    return -1;
  }
}

static int LoadTimespecR(struct Machine *m, i64 addr, struct timespec *ts) {
  return LoadTimespec(m, addr, ts, PROT_READ);
}

static int LoadTimespecRW(struct Machine *m, i64 addr, struct timespec *ts) {
  return LoadTimespec(m, addr, ts, PROT_READ | PROT_WRITE);
}

static int SysFutexWait(struct Machine *m,  //
                        i64 uaddr,          //
                        i32 op,             //
                        u32 expect,         //
                        i64 timeout_addr,   //
                        u32 bitset) {
  int rc, err = 0;
  u8 *mem;
  struct Dll *e;
  struct Futex *f;
  struct Futexes *t = GetFutexes(op);
  struct FutexWaiter *w;
  const struct timespec_linux *gtimeout;
  struct timespec now, tick, timeout, deadline;
  now = tick = GetTime();
  if (timeout_addr) {
    if (!(gtimeout = (const struct timespec_linux *)OsRead(
              m, timeout_addr, sizeof(*gtimeout)))) {
      return -1;
    }
    timeout.tv_sec = Read64(gtimeout->sec);
    timeout.tv_nsec = Read64(gtimeout->nsec);
    if (!(0 <= timeout.tv_nsec && timeout.tv_nsec < 1000000000)) {
      return einval();
    }
    if ((op & ~(FUTEX_CLOCK_REALTIME_LINUX | FUTEX_PRIVATE_FLAG_LINUX)) !=
        FUTEX_WAIT_BITSET_LINUX) {
      deadline = AddTime(now, timeout);  // FUTEX_WAIT: relative
    } else if (timeout.tv_sec < 0) {
      return einval();
    } else if (op & FUTEX_CLOCK_REALTIME_LINUX) {
      deadline = timeout;  // absolute, on our own clock already
    } else {
      // absolute on CLOCK_MONOTONIC; the wait below runs on CLOCK_REALTIME
      struct timespec mono = GetMonotonic();
      struct timespec left;
      if (CompareTime(timeout, mono) <= 0) {
        deadline = now;
      } else if ((left = SubtractTime(timeout, mono)).tv_sec >=
                 NUMERIC_MAX(time_t) - now.tv_sec - 1) {
        deadline = GetMaxTime();
      } else {
        deadline = AddTime(now, left);
      }
    }
  } else {
    deadline = GetMaxTime();
  }
  if (!(mem = OsWord(m, uaddr))) return -1;
#ifdef __wasm__
  if (GetSharedFutex(m, uaddr, op)) {
    return WaitSharedFutex(m, mem, expect, deadline, !timeout_addr);
  }
#endif
  LOCK(&t->lock);
  if (Load32(mem) != expect) {
    UNLOCK(&t->lock);
    return eagain();
  }
  if (!(e = dll_first(t->freewaiters))) {
    UNLOCK(&t->lock);
    LOG_ONCE(LOGF("ran out of futex waiters"));
    return enomem();
  }
  if (!(f = GetFutexLocked(t, GetFutexKey(uaddr, op)))) {
    UNLOCK(&t->lock);
    return -1;
  }
  dll_remove(&t->freewaiters, e);
  w = FUTEX_WAITER_CONTAINER(e);
  w->futex = f;
  w->left = 0;
  w->bitset = bitset;
  w->woken = false;
  w->requeued = false;
  ++f->waiters;
  LOCK(&f->lock);
  dll_make_last(&f->queue, &w->elem);
  UNLOCK(&f->lock);
  UNLOCK(&t->lock);
  THR_LOGF("pid=%d tid=%d is waiting at address %#" PRIx64, m->system->pid,
           m->tid, uaddr);
  for (;;) {
    if (m->killed) {
      rc = EAGAIN;
      break;
    }
    // Linux restarts a wait without a timeout, and ends a timed one with
    // EINTR whatever the handler's flags.
    if (CheckInterrupt(m, !timeout_addr)) {
      rc = EINTR;
      break;
    }
    // Not under the locks below: this may load a page of a file, which takes
    // locks that a fork takes before ours.
    if (!(op & FUTEX_PRIVATE_FLAG_LINUX)) {
      mem = OsWord(m, uaddr);
      err = mem ? 0 : errno;
    }
    // where it sleeps now: a requeue may have moved it, and the futex it
    // left is let go once it is off that futex's condition variable
    LOCK(&t->lock);
    if (w->left) {
      PutFutexLocked(t, w->left);
      w->left = 0;
    }
    f = w->futex;
    LOCK(&f->lock);
    UNLOCK(&t->lock);
    if (w->woken) {
      rc = 0;
    } else if (!w->requeued && !(op & FUTEX_PRIVATE_FLAG_LINUX) &&
               (!mem || Load32(mem) != expect)) {
      // A shared wait also ends when the word changes, which covers a waker
      // Blink cannot see (another process mapping the word elsewhere). A
      // private wait has no such waker and ends only on a wake, as on Linux,
      // and a requeued sleeper no longer watches its first word.
      rc = err;
    } else if (CompareTime(tick, deadline) >= 0) {
      rc = ETIMEDOUT;
    } else {
      tick = AddTime(tick, FromMilliseconds(kPollingMs));
      if (CompareTime(tick, deadline) > 0) tick = deadline;
      rc = pthread_cond_timedwait(&f->cond, &f->lock, &tick);
      rc = rc == ETIMEDOUT || !rc ? -1 : rc;  // look again
    }
    UNLOCK(&f->lock);
    if (rc != -1) break;
  }
  LOCK(&t->lock);
  if (w->left) PutFutexLocked(t, w->left);
  f = w->futex;
  LOCK(&f->lock);
  if (w->woken) rc = 0;  // a wake that raced a timeout or signal counts
  dll_remove(&f->queue, &w->elem);
  UNLOCK(&f->lock);
  PutFutexLocked(t, f);
  dll_make_first(&t->freewaiters, &w->elem);
  UNLOCK(&t->lock);
  if (rc) {
    errno = rc;
    rc = -1;
  }
  return rc;
}

// FUTEX_REQUEUE and FUTEX_CMP_REQUEUE: wake up to nwake sleepers at uaddr,
// then move up to nmove of the rest to uaddr2, where they sleep until a wake
// there. Returns how many were woken or moved.
static int SysFutexRequeue(struct Machine *m, i64 uaddr, i32 op, int nwake,
                           int nmove, i64 uaddr2, bool cmp, u32 val3) {
  u8 *mem;
  int n = 0;
  struct Dll *e, *next;
  struct Futex *f, *f2;
  struct Futexes *t = GetFutexes(op);
  struct FutexWaiter *w;
  if (nwake < 0 || nmove < 0) return einval();
  if (uaddr2 & 3) return einval();
  if (cmp && !(mem = OsWord(m, uaddr))) return -1;
#ifdef __wasm__
  u8 *word;
  if ((word = GetSharedFutex(m, uaddr, op))) {
    if (cmp && Load32(word) != val3) return eagain();
    return WakeSharedFutex(word, MIN((u32)nwake + (u32)nmove, INT_MAX), -1);
  }
#endif
  LOCK(&t->lock);
  if (cmp && Load32(mem) != val3) {
    UNLOCK(&t->lock);
    return eagain();
  }
  if (!(f = FindFutex(t, GetFutexKey(uaddr, op)))) {
    UNLOCK(&t->lock);
    return 0;
  }
  LOCK(&f->lock);
  n = FutexWakeLocked(f, nwake, -1);
  if (nmove && uaddr2 != uaddr) {
    for (e = dll_first(f->queue); e; e = dll_next(f->queue, e)) {
      if (!FUTEX_WAITER_CONTAINER(e)->woken) break;
    }
    if (e && (f2 = GetFutexLocked(t, GetFutexKey(uaddr2, op)))) {
      LOCK(&f2->lock);
      for (e = dll_first(f->queue); e && nmove; e = next) {
        next = dll_next(f->queue, e);
        w = FUTEX_WAITER_CONTAINER(e);
        if (w->woken) continue;
        dll_remove(&f->queue, &w->elem);
        dll_make_last(&f2->queue, &w->elem);
        w->futex = f2;
        w->requeued = true;
        ++f2->waiters;
        if (!w->left) {
          // it may be asleep on f's condition variable: its reference to f
          // stays until it wakes and looks where it is now
          w->left = f;
        } else {
          // moved twice before it woke: it sleeps on w->left's variable,
          // which keeps its own reference, so f's is let go
          --f->waiters;
          unassert(!pthread_cond_broadcast(&w->left->cond));
        }
        ++n;
        --nmove;
      }
      UNLOCK(&f2->lock);
      unassert(!pthread_cond_broadcast(&f->cond));
    }
  } else if (nmove) {
    // requeue onto the same word: they stay where they are, and Linux counts
    // them as requeued
    for (e = dll_first(f->queue); e && nmove; e = dll_next(f->queue, e)) {
      if (!FUTEX_WAITER_CONTAINER(e)->woken) {
        ++n;
        --nmove;
      }
    }
  }
  UNLOCK(&f->lock);
  if (!f->waiters) {  // every sleeper moved on from it
    ++f->waiters;
    PutFutexLocked(t, f);
  }
  UNLOCK(&t->lock);
  return n;
}

// FUTEX_WAKE_OP: atomically apply an operation to the word at uaddr2, wake
// up to nwake at uaddr, and if the old value at uaddr2 passed the comparison
// also wake up to nwake2 there. The decoding and the order of its failures
// (an unknown operation before the store, an unknown comparison after it)
// are Linux's.
static int SysFutexWakeOp(struct Machine *m, i64 uaddr, i32 fop, int nwake,
                          int nwake2, i64 uaddr2, u32 encoded) {
  u8 *mem;
  int n, op, cmp, oparg, cmparg, old, neu, hit;
  struct Futexes *t = GetFutexes(fop);
  if (uaddr2 & 3) return einval();
  op = (encoded >> 28) & 7;
  cmp = (encoded >> 24) & 15;
  oparg = (i32)(encoded << 8) >> 20;
  cmparg = (i32)(encoded << 20) >> 20;
  if (encoded & 0x80000000u) {  // FUTEX_OP_OPARG_SHIFT
    oparg = (int)(1u << (oparg & 31));
  }
  if (!(mem = m->system->abi->memory->pin(m, uaddr2, PROT_READ | PROT_WRITE))) {
    return -1;
  }
  if (op > 4) return enosys();
  LOCK(&t->lock);
  // one compare-and-swap inside the word's bus stripe: atomic against the
  // guest's locked operations and its plain stores alike (firebox#GHC)
  LockBus(mem);
  {
    u32 x = atomic_load_explicit((_Atomic(u32) *)mem, memory_order_acquire);
    do {
      old = (i32)Little32(x);
      switch (op) {
        case 0:
          neu = oparg;
          break;
        case 1:
          neu = (i32)((u32)old + (u32)oparg);
          break;
        case 2:
          neu = old | oparg;
          break;
        case 3:
          neu = old & ~oparg;
          break;
        default:
          neu = old ^ oparg;
          break;
      }
    } while (!atomic_compare_exchange_weak_explicit(
        (_Atomic(u32) *)mem, &x, Little32((u32)neu), memory_order_acq_rel,
        memory_order_acquire));
  }
  UnlockBus(mem);
  switch (cmp) {
    case 0:
      hit = old == cmparg;
      break;
    case 1:
      hit = old != cmparg;
      break;
    case 2:
      hit = old < cmparg;
      break;
    case 3:
      hit = old <= cmparg;
      break;
    case 4:
      hit = old > cmparg;
      break;
    case 5:
      hit = old >= cmparg;
      break;
    default:
      UNLOCK(&t->lock);
      return enosys();
  }
  UNLOCK(&t->lock);
  n = nwake > 0 ? SysFutexWake(m, uaddr, fop, nwake, -1) : 0;
  if (hit && nwake2 > 0) n += SysFutexWake(m, uaddr2, fop, nwake2, -1);
  return n;
}

static int SysFutex(struct Machine *m,  //
                    i64 uaddr,          //
                    i32 op,             //
                    u32 val,            //
                    i64 timeout_addr,   //
                    i64 uaddr2,         //
                    u32 val3) {
  int cmd = op & ~(FUTEX_PRIVATE_FLAG_LINUX | FUTEX_CLOCK_REALTIME_LINUX);
  // firebox#D1K: Linux's dispatch. FUTEX_CLOCK_REALTIME is for the timed
  // waits that take an absolute time; an unknown command, and the
  // priority-inheritance family (a kernel without CONFIG_FUTEX_PI, which is
  // what Blink is: it has no owner-boosting scheduler to offer), are ENOSYS;
  // a word not 4-byte aligned is EINVAL. Before, every command but WAIT,
  // WAKE and WAIT_BITSET was EINVAL, and misalignment EFAULT.
  if ((op & FUTEX_CLOCK_REALTIME_LINUX) && cmd != FUTEX_WAIT_BITSET_LINUX &&
      cmd != FUTEX_WAIT_REQUEUE_PI_LINUX && cmd != FUTEX_LOCK_PI2_LINUX) {
    return enosys();
  }
  switch (cmd) {
    case FUTEX_WAIT_LINUX:
    case FUTEX_WAKE_LINUX:
    case FUTEX_REQUEUE_LINUX:
    case FUTEX_CMP_REQUEUE_LINUX:
    case FUTEX_WAKE_OP_LINUX:
    case FUTEX_WAIT_BITSET_LINUX:
    case FUTEX_WAKE_BITSET_LINUX:
      break;
    default:
      LOGF("unsupported %s op %#x", "futex", op);
      return enosys();
  }
  if (uaddr & 3) return einval();
  switch (cmd) {
    case FUTEX_WAIT_LINUX:
      return SysFutexWait(m, uaddr, op, val, timeout_addr, -1);
    case FUTEX_WAKE_LINUX:
      return SysFutexWake(m, uaddr, op, val, -1);
    case FUTEX_WAIT_BITSET_LINUX:
      // firebox#MQ8: an absolute timeout, on CLOCK_MONOTONIC unless
      // FUTEX_CLOCK_REALTIME
      if (!val3) return einval();
      return SysFutexWait(m, uaddr, op, val, timeout_addr, val3);
    case FUTEX_WAKE_BITSET_LINUX:
      if (!val3) return einval();
      return SysFutexWake(m, uaddr, op, val, val3);
    case FUTEX_REQUEUE_LINUX:
      return SysFutexRequeue(m, uaddr, op, val, timeout_addr, uaddr2, false,
                             0);
    case FUTEX_CMP_REQUEUE_LINUX:
      return SysFutexRequeue(m, uaddr, op, val, timeout_addr, uaddr2, true,
                             val3);
    default:  // FUTEX_WAKE_OP
      return SysFutexWakeOp(m, uaddr, op, val, timeout_addr, uaddr2, val3);
  }
}

static void UnlockRobustFutex(struct Machine *m, u64 futex_addr,
                              bool ispending) {
  int owner;
  u32 value, replace;
  _Atomic(u32) *futex;
  if (futex_addr & 3) {
    LOGF("robust futex isn't aligned");
    return;
  }
  if (!(futex = (_Atomic(u32) *)OsRead(m, futex_addr, 4))) {
    LOGF("encountered efault in robust futex list");
    return;
  }
  for (value = atomic_load_explicit(futex, memory_order_acquire);;) {
    owner = value & FUTEX_TID_MASK_LINUX;
    if (ispending && !owner) {
      THR_LOGF("unlocking pending ownerless futex");
      SysFutexWake(m, futex_addr, 0, 1, -1);
      return;
    }
    if (owner && owner != m->tid) {
      THR_LOGF("robust futex 0x%08" PRIx32
               " was owned by %d but we're tid=%d pid=%d",
               value, owner, m->tid, m->system->pid);
      return;
    }
    replace = FUTEX_OWNER_DIED_LINUX | (value & FUTEX_WAITERS_LINUX);
    if (atomic_compare_exchange_weak_explicit(futex, &value, replace,
                                              memory_order_release,
                                              memory_order_acquire)) {
      THR_LOGF("successfully unlocked robust futex");
      if (value & FUTEX_WAITERS_LINUX) {
        THR_LOGF("waking robust futex waiters");
        SysFutexWake(m, futex_addr, 0, 1, -1);
      }
      return;
    } else {
      THR_LOGF("robust futex cas failed");
    }
  }
}

void UnlockRobustFutexes(struct Machine *m) {
  if (1) return;  // TODO: Figure out how these work.
  int limit = 1000;
  bool once = false;
  u64 list, item, pending;
  struct robust_list_linux *data;
  if (!(item = list = m->robust_list)) return;
  m->robust_list = 0;
  pending = 0;
  do {
    if (!(data = (struct robust_list_linux *)OsRead(m, item, sizeof(*data)))) {
      LOGF("encountered efault in robust futex list");
      break;
    }
    THR_LOGF("unlocking robust futex %#" PRIx64 " {.next=%#" PRIx64
             " .offset=%" PRId64 " .pending=%#" PRIx64 "}",
             item, Read64(data->next), Read64(data->offset),
             Read64(data->pending));
    if (!once) {
      pending = Read64(data->pending);
      once = true;
    }
    if (!--limit) {
      LOGF("encountered cycle or limit in robust futex list");
      break;
    }
    if (item != pending) {
      UnlockRobustFutex(m, item + Read64(data->offset), false);
    }
    item = Read64(data->next);
  } while (item != list);
  if (!pending) return;
  if (!(data =
            (struct robust_list_linux *)OsRead(m, pending, sizeof(*data)))) {
    LOGF("encountered efault in robust futex list");
    return;
  }
  THR_LOGF("unlocking pending robust futex %#" PRIx64 " {.next=%#" PRIx64
           " .offset=%" PRId64 " .pending=%#" PRIx64 "}",
           item, Read64(data->next), Read64(data->offset),
           Read64(data->pending));
  UnlockRobustFutex(m, pending + Read64(data->offset), true);
}

static i32 ReturnRobustList(struct Machine *m, i64 head_ptr_addr,
                            i64 len_ptr_addr) {
  u8 buf[8];
  Write64(buf, m->robust_list);
  OsCopyOut(m, head_ptr_addr, buf, sizeof(buf));
  Write64(buf, sizeof(struct robust_list_linux));
  OsCopyOut(m, len_ptr_addr, buf, sizeof(buf));
  return 0;
}

static i32 SysGetRobustList(struct Machine *m, int pid, i64 head_ptr_addr,
                            i64 len_ptr_addr) {
  int rc;
  struct Dll *e;
  struct Machine *m2;
  if (!pid || pid == m->tid) {
    rc = ReturnRobustList(m, head_ptr_addr, len_ptr_addr);
  } else {
    rc = -1;
    errno = ESRCH;
    LOCK(&m->system->machines_lock);
    for (e = dll_first(m->system->machines); e;
         e = dll_next(m->system->machines, e)) {
      m2 = MACHINE_CONTAINER(e);
      if (m2->tid == pid) {
        rc = ReturnRobustList(m2, head_ptr_addr, len_ptr_addr);
        break;
      }
    }
    UNLOCK(&m->system->machines_lock);
  }
  return rc;
}

static i32 SysSetRobustList(struct Machine *m, i64 head_addr, u64 len) {
  if (len != sizeof(struct robust_list_linux)) return einval();
  if (!OsValid(m, head_addr, len, PROT_READ | PROT_WRITE)) return -1;
  m->robust_list = head_addr;
  return 0;
}

static int ValidateAffinityPid(struct Machine *m, int pid) {
  bool ours = false;
  if (pid < 0) return esrch();
  if (!pid || pid == m->tid || pid == m->system->pid) return 0;
  LOCK(&m->system->machines_lock);
  for (struct Dll *e = dll_first(m->system->machines); e && !ours;
       e = dll_next(m->system->machines, e)) {
    ours = MACHINE_CONTAINER(e)->tid == pid;
  }
  UNLOCK(&m->system->machines_lock);
  if (!ours && kill(pid, 0) == -1 && errno == ESRCH) return -1;
  return eperm();
}

static int SysSchedSetaffinity(struct Machine *m,  //
                               i32 pid,            //
                               u64 cpusetsize,     //
                               i64 maskaddr) {
  if (ValidateAffinityPid(m, pid) == -1) return -1;
#ifdef HAVE_SCHED_GETAFFINITY
  u8 *mask;
  size_t i, n;
  cpu_set_t sysmask;
  GetCpuCount();  // call for effect
  n = MIN(cpusetsize, CPU_SETSIZE / 8) * 8;
  if (!(mask = (u8 *)AddToFreeList(m, malloc(n / 8)))) return -1;
  if (OsCopyIn(m, mask, maskaddr, n / 8) == -1) return -1;
  CPU_ZERO(&sysmask);
  for (i = 0; i < n; ++i) {
    if (mask[i / 8] & (1 << (i % 8))) {
      CPU_SET(i, &sysmask);
    }
  }
  return sched_setaffinity(0, sizeof(sysmask), &sysmask);
#else
  return 0;  // do nothing
#endif
}

static int SysSchedGetaffinity(struct Machine *m,  //
                               i32 pid,            //
                               u64 cpusetsize,     //
                               i64 maskaddr) {
  if (ValidateAffinityPid(m, pid) == -1) return -1;
#ifdef HAVE_SCHED_GETAFFINITY
  int rc;
  u8 *mask;
  size_t i, n;
  cpu_set_t sysmask;
  // Linux fills as many whole words as it has processors for
  n = MIN(ROUNDUP(GetCpuCount(), 64), CPU_SETSIZE);
  if (cpusetsize < n / 8 || (cpusetsize & 7)) return einval();
  if (!(mask = (u8 *)AddToFreeList(m, malloc(n / 8)))) return -1;
  rc = sched_getaffinity(0, sizeof(sysmask), &sysmask);
  unassert(rc == 0 || rc == -1);
  if (!rc) {
    rc = n / 8;
    memset(mask, 0, n / 8);
    for (i = 0; i < n; ++i) {
      if (CPU_ISSET(i, &sysmask)) {
        mask[i / 8] |= 1 << (i % 8);
      }
    }
    if (OsCopyOut(m, maskaddr, mask, n / 8) == -1) rc = -1;
  }
  return rc;
#else
  u8 *mask;
  unsigned i, rc, count;
  count = GetCpuCount();
  rc = ROUNDUP(count, 64) / 8;
  if (cpusetsize < rc) return einval();
  if (!(mask = (u8 *)AddToFreeList(m, calloc(1, rc)))) return -1;
  count = MIN(count, rc * 8);
  for (i = 0; i < count; ++i) {
    mask[i / 8] |= 1 << (i % 8);
  }
  if (OsCopyOut(m, maskaddr, mask, rc) == -1) rc = -1;
  return rc;
#endif
}

// PR_SET_NAME reads at most 15 bytes, stopping at a NUL, as Linux's
// strncpy_from_user does: a short name at the end of a mapping is fine.
static int SysPrctlSetName(struct Machine *m, i64 addr) {
  int i;
  char comm[16] = {0};
  for (i = 0; i < 15; ++i) {
    if (OsCopyIn(m, comm + i, addr + i, 1) == -1) return -1;
    if (!comm[i]) break;
  }
  memcpy(m->comm, comm, sizeof(comm));
  return 0;
}

static int SysPrctlHost(struct Machine *m, int op, i64 arg2, i64 arg3,
                        i64 arg4, i64 arg5) {
#if defined(__linux) || defined(HAVE_PRCTL)
  int sig;
  u8 word[4];
  switch (op) {
    case PR_SET_PDEATHSIG_LINUX:
      if (arg2 && (arg2 < 1 || arg2 > 64 || (sig = XlatSignal(arg2)) == -1)) {
        return einval();
      }
      return prctl(PR_SET_PDEATHSIG_LINUX, arg2 ? sig : 0, 0, 0, 0);
    case PR_GET_PDEATHSIG_LINUX:
    case PR_GET_CHILD_SUBREAPER_LINUX:
      if (!OsValid(m, arg2, sizeof(word), PROT_WRITE)) return efault();
      if (prctl(op, &sig, 0, 0, 0) == -1) return -1;
      if (op == PR_GET_PDEATHSIG_LINUX && sig) sig = UnXlatSignal(sig);
      Write32(word, sig);
      return OsCopyOut(m, arg2, word, sizeof(word));
    default:  // no_new_privs, dumpable, child_subreaper: the host checks the
              // arguments as Linux does
      return prctl(op, (unsigned long)arg2, (unsigned long)arg3,
                   (unsigned long)arg4, (unsigned long)arg5);
  }
#else
  return einval();
#endif
}

static int SysPrctl(struct Machine *m, int op, i64 arg2, i64 arg3, i64 arg4,
                    i64 arg5) {
  switch (op) {
    // firebox#TJA: the thread's name (Linux's comm): every thread has one,
    // inherited by threads and children, set from the program's basename by
    // execve. Before, both answered EINVAL.
    case PR_SET_NAME_LINUX:
      return SysPrctlSetName(m, arg2);
    case PR_GET_NAME_LINUX:
      return OsCopyOut(m, arg2, m->comm, sizeof(m->comm));
    // firebox#DBN: the parent-death signal, no_new_privs, the dumpable flag
    // and child-subreaper belong to the process the host runs, which an exec
    // may hand to another instance, so Blink keeps no copy and asks the
    // host's prctl (under firebox, the runtime's proc_prctl). A host without
    // prctl is a kernel without the options: EINVAL.
    case PR_SET_PDEATHSIG_LINUX:
    case PR_GET_PDEATHSIG_LINUX:
    case PR_SET_DUMPABLE_LINUX:
    case PR_GET_DUMPABLE_LINUX:
    case PR_SET_CHILD_SUBREAPER_LINUX:
    case PR_GET_CHILD_SUBREAPER_LINUX:
    case PR_SET_NO_NEW_PRIVS_LINUX:
    case PR_GET_NO_NEW_PRIVS_LINUX:
      return SysPrctlHost(m, op, arg2, arg3, arg4, arg5);
#ifdef PR_CAPBSET_DROP
    case PR_CAPBSET_DROP_LINUX:
      return prctl(PR_CAPBSET_DROP, arg2, arg3, arg4, arg5);
#else
    case PR_CAPBSET_DROP_LINUX:
      return einval();
#endif
    case PR_GET_SECCOMP_LINUX:
    case PR_SET_SECCOMP_LINUX:
      // avoid noisy feature check warnings in cosmopolitan
      if (!m->system->iscosmo) goto DefaultCase;
      return einval();
    default:
    DefaultCase:
      return m->system->abi->cpu_prctl(m, op, arg2);
  }
}

// unshare (firebox#TJA), decided as the linux-family libc provider decides
// it (musl-linux src/linux/unshare.c, #S7K), since blink64 links a provider
// without it. A process shares nothing with another one, so for a
// single-threaded caller unsharing files, fs or SysV undo changes nothing and
// succeeds, as on Linux; a multi-threaded caller would need a private copy
// for one thread, which Blink cannot give: ENOSYS. THREAD, SIGHAND and VM are
// EINVAL for a multi-threaded caller, and a user namespace implies THREAD and
// FS, as Linux decides. A namespace needs a privilege no guest holds: EPERM,
// the default container's answer. Before, unshare was ENOSYS.
static int SysUnshare(struct Machine *m, u64 flags) {
  int threads = 0;
  struct Dll *e;
  const u64 ns = CLONE_NEWNS_LINUX | CLONE_NEWCGROUP_LINUX |
                 CLONE_NEWUTS_LINUX | CLONE_NEWIPC_LINUX |
                 CLONE_NEWUSER_LINUX | CLONE_NEWPID_LINUX |
                 CLONE_NEWNET_LINUX | CLONE_NEWTIME_LINUX;
  const u64 ok = ns | CLONE_FILES_LINUX | CLONE_FS_LINUX |
                 CLONE_SYSVSEM_LINUX | CLONE_THREAD_LINUX |
                 CLONE_SIGHAND_LINUX | CLONE_VM_LINUX;
  if (flags & ~ok) return einval();
  if (flags & CLONE_NEWUSER_LINUX) flags |= CLONE_THREAD_LINUX | CLONE_FS_LINUX;
  LOCK(&m->system->machines_lock);
  for (e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    ++threads;
  }
  UNLOCK(&m->system->machines_lock);
  if (threads > 1) {
    if (flags & (CLONE_THREAD_LINUX | CLONE_SIGHAND_LINUX | CLONE_VM_LINUX)) {
      return einval();
    }
    if (flags & (CLONE_FILES_LINUX | CLONE_FS_LINUX)) return enosys();
  }
  if (flags & ns) return eperm();
  return 0;
}

static u64 Prot2Page(int prot) {
  if (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC)) return einval();
  return SetProtection(prot);
}

static int SysMprotect(struct Machine *m, i64 addr, u64 size, int prot) {
  _Static_assert(PROT_READ == 1, "");
  _Static_assert(PROT_WRITE == 2, "");
  _Static_assert(PROT_EXEC == 4, "");
  int rc;
  int unsupported;
  if (size > NUMERIC_MAX(size_t)) return eoverflow();
  if (!IsValidAddrSize(addr, size)) return einval();
  if ((unsupported = prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC))) {
    LOGF("unsupported mprotect() protection: %#x", unsupported);
    return einval();
  }
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  rc = ProtectVirtual(m->system, addr, size, prot, false);
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

// Advice values a Linux 6.x kernel accepts, less the ones that need
// privilege or a kernel feature this host does not offer (hwpoison and soft
// offlining, guard regions), which such a kernel rejects with EINVAL.
static bool IsKnownAdvice(int advice) {
  switch (advice) {
    case MADV_NORMAL_LINUX:
    case MADV_RANDOM_LINUX:
    case MADV_SEQUENTIAL_LINUX:
    case MADV_WILLNEED_LINUX:
    case MADV_DONTNEED_LINUX:
    case MADV_FREE_LINUX:
    case MADV_REMOVE_LINUX:
    case MADV_DONTFORK_LINUX:
    case MADV_DOFORK_LINUX:
    case MADV_MERGEABLE_LINUX:
    case MADV_UNMERGEABLE_LINUX:
    case MADV_HUGEPAGE_LINUX:
    case MADV_NOHUGEPAGE_LINUX:
    case MADV_DONTDUMP_LINUX:
    case MADV_DODUMP_LINUX:
    case MADV_WIPEONFORK_LINUX:
    case MADV_KEEPONFORK_LINUX:
    case MADV_COLD_LINUX:
    case MADV_PAGEOUT_LINUX:
    case MADV_POPULATE_READ_LINUX:
    case MADV_POPULATE_WRITE_LINUX:
    case MADV_DONTNEED_LOCKED_LINUX:
    case MADV_COLLAPSE_LINUX:
      return true;
    default:
      return false;
  }
}

// firebox#E3F: this used to return 0 for every call and do nothing. See
// AdviseVirtual() for what each advice does to the guest's memory.
static int SysMadvise(struct Machine *m, i64 addr, u64 len, int advice) {
  int rc;
  u64 size;
  if (!IsKnownAdvice(advice)) return einval();
  if (addr & 4095) return einval();
  size = ROUNDUP(len, 4096);
  if (len && !size) return einval();
  if ((u64)addr + size < (u64)addr) return einval();
  if (!size) return 0;
  if (!IsValidAddrSize(addr, size)) return enomem();
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  rc = AdviseVirtual(m->system, addr, size, advice);
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

static i64 SysBrk(struct Machine *m, i64 addr) {
  i64 rc, size;
  long pagesize;
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  MEM_LOGF("brk(%#" PRIx64 ") currently %#" PRIx64, addr, m->system->brk);
  pagesize = FLAG_pagesize;
  addr = ROUNDUP(addr, pagesize);
  if (addr >= kNullSize) {
    if (addr > m->system->brk &&
        !IsFullyUnmapped(m->system, m->system->brk,
                         addr - m->system->brk + pagesize)) {
      /* firebox#CDX: the break never grows over another mapping, and keeps
       * a page of gap below it, as Linux's brk() checks (mm/mmap.c: the
       * next vma must start at or above newbrk + PAGE_SIZE); on refusal it
       * returns the old break and the allocator falls back to mmap. Blink
       * reserved the range MAP_FIXED-style instead, so once an mmap had
       * landed just above the break (a thread stack, in Codex), the heap
       * grew over it, and munmapping that stack at exit unmapped heap pages
       * still in use: SIGSEGV in the guest after its work was done. */
      MEM_LOGF("brk(%#" PRIx64 ") refused: [%#" PRIx64 ",%#" PRIx64
               ") is not free",
               addr, m->system->brk, addr + pagesize);
    } else if (addr > m->system->brk) {
      size = addr - m->system->brk;
      CleanseMemory(m->system, size);
      if (m->system->lockfuture && !MayLockMore(m->system, size)) {
        // the break stays
      } else if (m->system->rss < GetMaxRss(m->system)) {
        if (size / 4096 + m->system->vss < GetMaxVss(m->system)) {
          if (ReserveVirtual(m->system, m->system->brk, addr - m->system->brk,
                             PAGE_FILE | PAGE_RW | PAGE_U | PAGE_XD, -1, 0, 0,
                             0) != -1) {
            if (!m->system->brkchanged) {
              unassert(AddFileMap(m->system, m->system->brk,
                                  addr - m->system->brk, "[heap]", -1));
              m->system->brkchanged = true;
            }
            MEM_LOGF("increased break %" PRIx64 " -> %" PRIx64, m->system->brk,
                     addr);
            if (m->system->lockfuture) {
              SetLocked(m->system, m->system->brk, addr, true);
            }
            m->system->brk = addr;
          }
        } else {
          LOGF("not enough virtual memory (%lx / %#lx pages) to map size "
               "%#" PRIx64,
               m->system->vss, GetMaxVss(m->system), size);
        }
      } else {
        LOGF("ran out of resident memory (%#lx / %#lx pages)", m->system->rss,
             GetMaxRss(m->system));
      }
    } else if (addr < m->system->brk) {
      if (FreeVirtual(m->system, addr, m->system->brk - addr) != -1) {
        m->system->brk = addr;
      }
    }
  }
  rc = m->system->brk;
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

static int SysMunmap(struct Machine *m, i64 virt, u64 size) {
  int rc;
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  rc = FreeVirtual(m->system, virt, size);
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

int GetOflags(struct Machine *m, int fildes) {
  int oflags;
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    oflags = fd->oflags;
  } else {
    oflags = -1;
  }
  UNLOCK(&m->system->fds.lock);
  return oflags;
}

// Whether this program may lock memory at all: root, or a limit above 0.
static bool MayLock(void) {
  struct rlimit lim;
  return !geteuid() || getrlimit(RLIMIT_MEMLOCK, &lim) || lim.rlim_cur;
}

static i64 SysMmapImpl(struct Machine *m, i64 virt, i64 size, int prot,
                       int flags, int fildes, i64 offset) {
  u64 key;
  int oflags;
  bool fixedmap;
  bool lock = false;
  i64 newautomap;
  if (!IsValidAddrSize(virt, size)) return einval();
  if (flags & MAP_GROWSDOWN_LINUX) return enotsup();
  if ((key = Prot2Page(prot)) == (u64)-1) return einval();
  if ((flags & MAP_LOCKED_LINUX) && !MayLock()) return eperm();
  if ((flags & MAP_LOCKED_LINUX) || m->system->lockfuture) {
    lock = true;
    if (!MayLockMore(m->system, ROUNDUP(size, 4096))) return eagain();
  }
#ifdef BLINK_A64
  if (!(flags & MAP_ANONYMOUS_LINUX)) {
    // these proc files cannot be mapped on Linux either
    struct Fd *fd;
    bool proc;
    LOCK(&m->system->fds.lock);
    proc = (fd = GetFd(&m->system->fds, fildes)) && fd->proc;
    UNLOCK(&m->system->fds.lock);
    if (proc) return enodev();
  }
#endif
  CleanseMemory(m->system, size);
  if (m->system->rss >= GetMaxRss(m->system)) {
    LOGF("ran out of resident memory (%lx / %lx pages)", m->system->rss,
         GetMaxRss(m->system));
    return enomem();
  }
  if (size / 4096 + m->system->vss > GetMaxVss(m->system)) {
    LOGF("not enough virtual memory (%lx / %lx pages) to map size %" PRIx64,
         m->system->vss, GetMaxVss(m->system), size);
    return enomem();
  }
  if (flags & MAP_ANONYMOUS_LINUX) {
    fildes = -1;
    if ((flags & MAP_TYPE_LINUX) == MAP_FILE_LINUX) {
      return einval();
    }
  } else if (offset < 0) {
    return einval();
  } else if (offset > NUMERIC_MAX(off_t)) {
    return eoverflow();
  }
  if (fildes != -1) {
    if ((oflags = GetOflags(m, fildes)) == -1) return -1;
    if ((oflags & O_ACCMODE) == O_WRONLY ||  //
        ((prot & PROT_WRITE) &&              //
         (oflags & O_APPEND)) ||             //
        ((prot & PROT_WRITE) &&              //
         (flags & MAP_SHARED_LINUX) &&       //
         (oflags & O_ACCMODE) != O_RDWR)) {  //
      errno = EACCES;
      return -1;
    }
  }
  newautomap = -1;
  fixedmap = false;
  if (flags & MAP_FIXED_LINUX) {
    fixedmap = true;
    goto CreateTheMap;
  }
  if (flags & MAP_FIXED_NOREPLACE_LINUX) {
    if (IsFullyUnmapped(m->system, virt, size)) {
      goto CreateTheMap;
    } else {
      MEM_LOGF("memory already exists on the interval"
               " [%" PRIx64 ",%" PRIx64 ")\n"
               "%s",
               virt, virt + size, FormatPml4t(g_machine));
      errno = EEXIST;
      virt = -1;
      goto Finished;
    }
  }
  if (HasLinearMapping() && FLAG_vabits <= 47 && !kSkew && !virt) {
    goto CreateTheMap;
  }
  if ((!virt || !IsFullyUnmapped(m->system, virt, size))) {
    if ((virt = FindVirtual(m->system, m->system->automap, size)) == -1) {
      goto Finished;
    }
    newautomap = ROUNDUP(virt + size, FLAG_pagesize);
    if (newautomap >= FLAG_automapend) {
      newautomap = FLAG_automapstart;
    }
  }
CreateTheMap:
  virt = ReserveVirtual(m->system, virt, size, key, fildes, offset,
                        !!(flags & MAP_SHARED_LINUX), fixedmap);
  if (virt != -1 && lock) {
    SetLocked(m->system, virt, virt + ROUNDUP(size, 4096), true);
  }
  if (virt != -1 && newautomap != -1) {
    m->system->automap = newautomap;
  }
Finished:
  return virt;
}

static i64 SysMmap(struct Machine *m, i64 virt, u64 size, int prot, int flags,
                   int fildes, i64 offset) {
  i64 res;
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  res = SysMmapImpl(m, virt, size, prot, flags, fildes, offset);
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return res;
}

// firebox#6X4: mremap(2) as Linux 7.0 defines it (mm/mremap.c). Blink used
// to answer every call with ENOMEM, so musl's pthread_getattr_np, which
// finds the main thread's stack by growing one page at a time downward
// until mremap says EFAULT (nothing mapped) instead of ENOMEM (mapped, but
// cannot grow in place), walked the whole address space: Node never
// started. The kernel's order of checks is kept, because the errno a
// caller sees depends on it.
//
// What blink cannot do fails the way Linux fails a resize it cannot make,
// with ENOMEM: growing a file or shared mapping (blink holds no handle on
// the file or the shared object to extend it with), a zero old_size (which
// duplicates a shared mapping), and growing or moving anything in linear
// mode (the guest page is a host page at a fixed address). MREMAP_DONTUNMAP
// of a file or shared mapping is EINVAL, as on Linux before 5.13.

static i64 MremapNewAddress(struct System *s, i64 hint, i64 size) {
  i64 virt, newautomap;
  if (hint && IsValidAddrSize(hint, size) && IsFullyUnmapped(s, hint, size)) {
    return hint;
  }
  if ((virt = FindVirtual(s, s->automap, size)) == -1) return -1;
  newautomap = ROUNDUP(virt + size, FLAG_pagesize);
  if (newautomap >= FLAG_automapend) newautomap = FLAG_automapstart;
  s->automap = newautomap;
  return virt;
}

// The private anonymous pages a mapping gains when it grows from `old_size`
// to `new_size` at `virt`; they take the protection and fork advice of `pt`.
static int MremapGrow(struct System *s, i64 virt, u64 old_size, u64 new_size,
                      u64 pt) {
  if (ReserveVirtual(s, virt + old_size, new_size - old_size,
                     pt & (PAGE_PROT | PAGE_NOFORK | PAGE_WIPE),
                     -1, 0, false, false) == -1) {
    return -1;
  }
  if (CountLocked(s, virt, virt + 4096)) {
    SetLocked(s, virt + old_size, virt + new_size, true);
  }
  return 0;
}

static int MremapCanMove(int kind, u64 old_size, u64 new_size,
                         bool dontunmap) {
  if (kind == kVmaLinear) {
    LOGF("mremap() cannot move or grow memory in linear mode (try -m)");
    return enomem();
  }
  if (dontunmap && kind != kVmaAnon) return einval();
  if (!old_size) {
    LOGF("mremap() cannot duplicate a shared mapping (old_size 0)");
    return enomem();
  }
  if (new_size > old_size && kind != kVmaAnon) {
    LOGF("mremap() cannot grow a file or shared mapping");
    return enomem();
  }
  return 0;
}

static i64 MremapImpl(struct Machine *m, i64 addr, u64 old_size, u64 new_size,
                      u64 flags, i64 new_addr) {
  int kind;
  u64 limit, pt;
  i64 dst, v, end;
  bool newaddr, dontunmap;
  struct System *s = m->system;
  // check_mremap_params()
  if (flags & ~(u64)(MREMAP_MAYMOVE_LINUX | MREMAP_FIXED_LINUX |
                     MREMAP_DONTUNMAP_LINUX)) {
    return einval();
  }
  if (addr & 4095) return einval();
  old_size = ROUNDUP(old_size, 4096);  // a size within a page of 2^64 is 0
  new_size = ROUNDUP(new_size, 4096);
  if (!new_size) return einval();
  if (new_size > s->abi->task_size) return einval();
  dontunmap = !!(flags & MREMAP_DONTUNMAP_LINUX);
  newaddr = !!(flags & (MREMAP_FIXED_LINUX | MREMAP_DONTUNMAP_LINUX));
  if (newaddr) {
    if ((u64)new_addr > s->abi->task_size - new_size) return einval();
    if (new_addr & 4095) return einval();
    if (!(flags & MREMAP_MAYMOVE_LINUX)) return einval();
    if (dontunmap && old_size != new_size) return einval();
    if ((u64)addr + old_size > (u64)new_addr &&
        (u64)new_addr + new_size > (u64)addr) {
      return einval();
    }
  }
  if ((u64)addr >= s->abi->task_size) return efault();
  // remap_move(): a same-size MREMAP_FIXED move may span several mappings
  // and the holes between them, as long as the range starts mapped
  if ((flags & MREMAP_FIXED_LINUX) && old_size == new_size) {
    if ((kind = GetVmaKind(s, addr)) == kVmaNone) return efault();
    end = MIN((u64)addr + old_size, s->abi->task_size);
    for (v = addr; v < end; v = GetVmaEnd(s, v, end)) {
      while (v < end && GetVmaKind(s, v) == kVmaNone) v += 4096;
      if (v < end && MremapCanMove(GetVmaKind(s, v), 1, 1, dontunmap)) {
        return -1;
      }
    }
    MoveVirtual(s, addr, new_addr, end - addr, dontunmap);
    return new_addr;
  }
  // check_prep_vma()
  if ((kind = GetVmaKind(s, addr)) == kVmaNone) return efault();
  pt = LoadLeafPte(s, addr);
  if (new_size > old_size || newaddr) {
    if (!old_size && kind != kVmaShared) return einval();
    // a shrink may cross into other mappings; what stays may not
    limit = MIN(old_size, new_size);
    if (limit > s->abi->task_size - addr ||
        GetVmaEnd(s, addr, addr + limit) != addr + limit) {
      return efault();
    }
    if (new_size > old_size &&
        (new_size - old_size) / 4096 + s->vss > GetMaxVss(s)) {
      return enomem();
    }
    if (new_size > old_size && CountLocked(s, addr, addr + 4096) &&
        !MayLockMore(s, new_size - old_size)) {
      return eagain();
    }
  }
  if (newaddr) {
    // mremap_to()
    if (MremapCanMove(kind, MIN(old_size, new_size), new_size, dontunmap)) {
      return -1;
    }
    if (dontunmap && old_size / 4096 + s->vss > GetMaxVss(s)) {
      return enomem();
    }
    if (flags & MREMAP_FIXED_LINUX) {
      if (FreeVirtual(s, new_addr, new_size)) return -1;
      dst = new_addr;
    } else if ((dst = MremapNewAddress(s, new_addr, new_size)) == -1) {
      return -1;
    }
    if (old_size > new_size) {
      if (FreeVirtual(s, addr + new_size, old_size - new_size)) return -1;
      old_size = new_size;
    }
    MoveVirtual(s, addr, dst, old_size, dontunmap);
    if (new_size > old_size && MremapGrow(s, dst, old_size, new_size, pt)) {
      return -1;
    }
    return dst;
  }
  // mremap_at()
  if (old_size == new_size) return addr;
  if (old_size > new_size) {
    if (!IsValidAddrSize(addr + new_size, old_size - new_size)) {
      return einval();
    }
    if (FreeVirtual(s, addr + new_size, old_size - new_size)) return -1;
    return addr;
  }
  // expand_vma(): in place, if [addr, addr + old_size) is the end of its
  // mapping and nothing is mapped after it
  if (GetVmaEnd(s, addr, addr + old_size + 4096) == addr + old_size &&
      new_size <= s->abi->task_size - addr &&
      IsFullyUnmapped(s, addr + old_size, new_size - old_size)) {
    if (kind != kVmaAnon && MremapCanMove(kind, old_size, new_size, false)) {
      return -1;
    }
    if (MremapGrow(s, addr, old_size, new_size, pt)) return -1;
    return addr;
  }
  if (!(flags & MREMAP_MAYMOVE_LINUX)) return enomem();
  if (MremapCanMove(kind, old_size, new_size, false)) return -1;
  if ((dst = MremapNewAddress(s, 0, new_size)) == -1) return -1;
  MoveVirtual(s, addr, dst, old_size, false);
  if (MremapGrow(s, dst, old_size, new_size, pt)) return -1;
  return dst;
}

static i64 SysMremap(struct Machine *m, i64 addr, u64 old_size, u64 new_size,
                     u64 flags, i64 new_addr) {
  i64 res;
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  res = MremapImpl(m, addr, old_size, new_size, flags, new_addr);
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return res;
}

// firebox#P3J: mlock(2) and its relatives, as Linux 7.0 answers them
// (mm/mlock.c). What a program can see of a lock is the count: against
// RLIMIT_MEMLOCK, in VmLck, and in the calls that refuse locked pages.
// A locked page is also present, so mlock() faults it in, and a range that
// can't be is ENOMEM. The lock then stands all the same, as on Linux.

// Locks or unlocks the pages from `a` to `b`, up to the first hole.
static int LockRange(struct System *s, i64 a, i64 b, bool lock) {
  i64 v = a;
  while (v < b && (LoadLeafPte(s, v) & PAGE_V)) v += 4096;
  SetLocked(s, a, v, lock);
  return v < b ? enomem() : 0;
}

// The caller holds mmap_lock, so no page needs the lock that a system call
// takes on each one it touches. It is given back at once: every lookup goes
// through all of them, which for a gigabyte would be 34 billion steps.
static int FaultIn(struct Machine *m, i64 a, i64 b) {
  for (; a < b; a += 4096) {
    u64 pt = LoadLeafPte(m->system, a);
    if (!(pt & PAGE_U)) return enomem();
    if (HasLinearMapping()) continue;  // the host has it already
    u64 need = (pt & PAGE_RW) && !(pt & PAGE_MUG) ? PAGE_RW : PAGE_U;
    ++m->sysdepth;
    bool ok = !!LookupAddress2(m, a, need, need);
    --m->sysdepth;
    CollectPageLocks(m);
    if (!ok) {
      // EFAULT is a page past the end of its file, else memory ran out
      return errno == EFAULT ? enomem() : eagain();
    }
  }
  return 0;
}

static int LockMemory(struct Machine *m, i64 virt, u64 size, bool present) {
  int rc;
  i64 a = virt & -4096;
  struct System *s = m->system;
  if (!MayLock()) return eperm();
  size = ROUNDUP(size + (virt & 4095), 4096);
  if (!size) return 0;
  LOCK(&s->mmap_lock);
  if (size > s->abi->task_size || (u64)a > s->abi->task_size - size) {
    rc = (u64)a + size < size ? einval() : enomem();
  } else if (!MayLockMore(s, size - CountLocked(s, a, a + size) * 4096)) {
    rc = enomem();
  } else if (!(rc = LockRange(s, a, a + size, true)) && present) {
    rc = FaultIn(m, a, a + size);
  }
  UNLOCK(&s->mmap_lock);
  return rc;
}

static int SysMlock(struct Machine *m, i64 virt, u64 size) {
  return LockMemory(m, virt, size, true);
}

static int SysMlock2(struct Machine *m, i64 virt, u64 size, int flags) {
  if (flags & ~MLOCK_ONFAULT_LINUX) return einval();
  return LockMemory(m, virt, size, !flags);
}

static int SysMunlock(struct Machine *m, i64 virt, u64 size) {
  int rc;
  i64 a = virt & -4096;
  struct System *s = m->system;
  size = ROUNDUP(size + (virt & 4095), 4096);
  if (!size) return 0;
  if ((u64)a + size < size) return einval();
  if (size > s->abi->task_size || (u64)a > s->abi->task_size - size) {
    return enomem();
  }
  LOCK(&s->mmap_lock);
  rc = LockRange(s, a, a + size, false);
  UNLOCK(&s->mmap_lock);
  return rc;
}

// Pages that are already mapped aren't faulted in: Linux ignores what that
// step answers here, so a program can't rely on it.
static int SysMlockall(struct Machine *m, int flags) {
  int rc = 0;
  struct System *s = m->system;
  if (!flags || flags == MCL_ONFAULT_LINUX ||
      (flags &
       ~(MCL_CURRENT_LINUX | MCL_FUTURE_LINUX | MCL_ONFAULT_LINUX))) {
    return einval();
  }
  if (!MayLock()) return eperm();
  LOCK(&s->mmap_lock);
  if ((flags & MCL_CURRENT_LINUX) &&
      !MayLockMore(s, (s->vss - CountLocked(s, 0, s->abi->task_size)) * 4096)) {
    rc = enomem();
  } else {
    s->lockfuture = flags & MCL_FUTURE_LINUX;
    if (flags & MCL_CURRENT_LINUX) LockAllVirtual(s);
  }
  UNLOCK(&s->mmap_lock);
  return rc;
}

static int SysMunlockall(struct Machine *m) {
  struct System *s = m->system;
  LOCK(&s->mmap_lock);
  s->lockedcount = s->lockfuture = 0;
  UNLOCK(&s->mmap_lock);
  return 0;
}

static int XlatMsyncFlags(int flags) {
  int sysflags;
  if (flags & ~(MS_ASYNC_LINUX | MS_SYNC_LINUX | MS_INVALIDATE_LINUX)) {
    LOGF("unsupported msync() flags %#x", flags);
    return einval();
  }
  // According to POSIX, either MS_SYNC or MS_ASYNC must be specified
  // in flags, and indeed failure to include one of these flags will
  // cause msync() to fail on some systems. However, Linux permits a
  // call to msync() that specifies neither of these flags, with
  // semantics that are (currently) equivalent to specifying MS_ASYNC.
  // ──Quoth msync(2) of Linux Programmer's Manual
  if (flags & MS_ASYNC_LINUX) {
    sysflags = MS_ASYNC;
  } else if (flags & MS_SYNC_LINUX) {
    sysflags = MS_SYNC;
  } else {
    sysflags = MS_ASYNC;
  }
  if (flags & MS_INVALIDATE_LINUX) {
    sysflags |= MS_INVALIDATE;
  }
#ifdef __FreeBSD__
  // FreeBSD's manual says "The flags argument was both MS_ASYNC and
  // MS_INVALIDATE. Only one of these flags is allowed." which makes
  // following the POSIX recommendation somewhat difficult.
  if (sysflags == (MS_ASYNC | MS_INVALIDATE)) {
    sysflags = MS_INVALIDATE;
  }
#endif
  return sysflags;
}

static int SysMsync(struct Machine *m, i64 virt, u64 size, int flags) {
  if (size > NUMERIC_MAX(size_t)) return eoverflow();
  if ((flags = XlatMsyncFlags(flags)) == -1) return -1;
  return SyncVirtual(m->system, virt, size, flags);
}

// The host has descriptors open that aren't the guest's: Blink's log, for one.
static bool IsGuestFd(struct Machine *m, int fildes) {
  bool res;
  LOCK(&m->system->fds.lock);
  res = !!GetFd(&m->system->fds, fildes);  // leaves EBADF if not
  UNLOCK(&m->system->fds.lock);
  return res;
}

// Enters a duplicate the host has made, in place of what had its number.
static void AddDupLocked(struct Machine *m, int fildes, int newfildes,
                         bool cloexec) {
  int oflags;
  struct Fd *fd;
  if ((fd = GetFd(&m->system->fds, newfildes))) {
    dll_remove(&m->system->fds.list, &fd->elem);
    RetireFd(fd);
    FreeFd(fd);
  }
  // Another thread may have closed the original since. The duplicate stays.
  fd = GetFd(&m->system->fds, fildes);
  oflags = fd ? fd->oflags : VfsFcntl(newfildes, F_GETFL, 0);
  oflags = (oflags & ~O_CLOEXEC) | (cloexec ? O_CLOEXEC : 0);
  unassert(ForkFd(&m->system->fds, fd, newfildes, oflags));
}

static void AddDup(struct Machine *m, int fildes, int newfildes, bool cloexec) {
  LOCK(&m->system->fds.lock);
  AddDupLocked(m, fildes, newfildes, cloexec);
  UNLOCK(&m->system->fds.lock);
}

// Makes room for a dup2() or dup3() onto a number that Blink itself uses.
static bool ClaimFd(struct Machine *m, int fildes, int newfildes) {
  if (!IsGuestFd(m, fildes)) return false;
  if (!IsGuestFd(m, newfildes) &&
      !(MoveErrorFd(newfildes) && MoveLogFd(newfildes))) {
    emfile();
    return false;
  }
  return true;
}

static int SysDup1(struct Machine *m, i32 fildes) {
  int lim;
  int newfildes;
  if (!IsGuestFd(m, fildes)) return ebadf();
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  if ((newfildes = VfsDup(fildes)) != -1) {
    if (newfildes >= lim) {
      VfsClose(newfildes);
      return emfile();
    }
    AddDup(m, fildes, newfildes, false);
  }
  return newfildes;
}

// Has the host put a duplicate in place of what has its number, and enters it,
// in one step for a fork beside it. The host closes the file that was there,
// which can take its time for a socket (SO_LINGER). So that is left to a close
// after the lock is released.
static int ReplaceFd(struct Machine *m, int fildes, int newfildes,
                     bool cloexec) {
  struct Fd *fd;
  u64 changed = 0;
  int rc, err, old = -1;
  LOCK(&m->system->fds.lock);
  if (!GetFd(&m->system->fds, fildes)) {
    UNLOCK(&m->system->fds.lock);
    return ebadf();
  }
  if ((fd = GetFd(&m->system->fds, newfildes))) {
    if (fd->socktype) old = VfsFcntl(newfildes, F_DUPFD_CLOEXEC, kMinBlinkFd);
    changed = ForgetEventFd(newfildes);
  }
  // Linux and POSIX list EINTR for dup2 and dup3
  do {
#ifdef HAVE_DUP3
    rc = VfsDup3(fildes, newfildes, cloexec ? O_CLOEXEC : 0);
#else
    rc = VfsDup2(fildes, newfildes);
#endif
  } while (rc == -1 && errno == EINTR);
  if (rc != -1) {
#ifndef HAVE_DUP3
    if (cloexec) unassert(!VfsFcntl(newfildes, F_SETFD, FD_CLOEXEC));
#endif
    AddDupLocked(m, fildes, newfildes, cloexec);
  }
  UNLOCK(&m->system->fds.lock);
  err = errno;
  if (changed) SyncWatched(m->system, changed);
  if (old != -1) VfsClose(old);
  errno = err;
  return rc;
}

static int SysDup2(struct Machine *m, i32 fildes, i32 newfildes) {
  int rc;
  if (newfildes < 0) {
    LOGF("dup2() ebadf");
    return ebadf();
  }
  if (fildes == newfildes) {
    // no-op system call, but still must validate
    rc = IsGuestFd(m, fildes) ? fildes : -1;
  } else if (newfildes >= GetFileDescriptorLimit(m->system)) {
    return ebadf();
  } else if (!ClaimFd(m, fildes, newfildes)) {
    return -1;
  } else {
    rc = ReplaceFd(m, fildes, newfildes, false);
  }
  return rc;
}

static int SysDup3(struct Machine *m, i32 fildes, i32 newfildes, i32 flags) {
  if (newfildes < 0) return ebadf();
  if (fildes == newfildes) return einval();
  if (flags & ~O_CLOEXEC_LINUX) return einval();
  if (newfildes >= GetFileDescriptorLimit(m->system)) return ebadf();
  if (!ClaimFd(m, fildes, newfildes)) return -1;
  return ReplaceFd(m, fildes, newfildes, flags & O_CLOEXEC_LINUX);
}

static int SysDupf(struct Machine *m, i32 fildes, i32 minfildes, int cmd) {
  int lim, newfildes;
  if (!IsGuestFd(m, fildes)) return ebadf();
  if (minfildes >= (lim = GetFileDescriptorLimit(m->system))) return emfile();
  // a fork child looks for what isn't listed yet up to a bit above this
  LOCK(&m->system->fds.lock);
  if (minfildes > m->system->fds.top) m->system->fds.top = minfildes;
  UNLOCK(&m->system->fds.lock);
  if ((newfildes = VfsFcntl(fildes, cmd, minfildes)) != -1) {
    if (newfildes >= lim) {
      VfsClose(newfildes);
      return emfile();
    }
    AddDup(m, fildes, newfildes, cmd == F_DUPFD_CLOEXEC);
  }
  return newfildes;
}

static void FixupSock(int fd, int flags) {
  if (flags & SOCK_CLOEXEC_LINUX) {
    unassert(!VfsFcntl(fd, F_SETFD, FD_CLOEXEC));
  }
  if (flags & SOCK_NONBLOCK_LINUX) {
    unassert(!VfsFcntl(fd, F_SETFL, O_NDELAY));
  }
}

#ifndef BUILD_TIMESTAMP
#define BUILD_TIMESTAMP __TIMESTAMP__
#endif
#ifndef BLINK_VERSION
#define BLINK_VERSION "BLINK_VERSION_UNKNOWN"
#warning "-DBLINK_VERSION=... should be passed to blink/syscall.c"
#endif
#ifndef LINUX_VERSION
#define LINUX_VERSION "LINUX_VERSION_UNKNOWN"
#warning "-DLINUX_VERSION=... should be passed to blink/syscall.c"
#endif
#ifndef BLINK_COMMITS
#define BLINK_COMMITS "BLINK_COMMITS_UNKNOWN"
#warning "-DBLINK_COMMITS=... should be passed to blink/syscall.c"
#endif
#ifndef BLINK_UNAME_V
#define BLINK_UNAME_V "BLINK_UNAME_V_UNKNOWN"
#warning "-DBLINK_UNAME_V=... should be passed to blink/syscall.c"
#endif

static int SysUname(struct Machine *m, i64 utsaddr) {
  struct utsname_linux uts;
  union {
    char host[sizeof(uts.nodename)];
    char domain[sizeof(uts.domainname)];
  } u;
  memset(&uts, 0, sizeof(uts));
  strcpy(uts.machine, m->system->abi->machine);
  strcpy(uts.sysname, "Linux");
  strcpy(uts.release, LINUX_VERSION "-blink-" BLINK_VERSION);
  strcpy(uts.version, "#" BLINK_COMMITS " " BLINK_UNAME_V " " BUILD_TIMESTAMP);
  memset(u.host, 0, sizeof(u.host));
  gethostname(u.host, sizeof(u.host) - 1);
  strcpy(uts.nodename, u.host);
#ifdef HAVE_GETDOMAINNAME
  memset(u.domain, 0, sizeof(u.domain));
  if (getdomainname(u.domain, sizeof(u.domain) - 1) != 0 || !*u.domain)
#endif
  {
    strcpy(u.domain, "(none)");
  }
  strcpy(uts.domainname, u.domain);
  return OsStore(m, utsaddr, &uts, sizeof(uts));
}

static int SysSocket(struct Machine *m, i32 family, i32 type, i32 protocol) {
  struct Fd *fd;
  int lim, flags, fildes;
  flags = type & (SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  type &= ~(SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  if ((type = XlatSocketType(type)) == -1) return -1;
  if ((family = XlatSocketFamily(family)) == -1) return -1;
  if ((protocol = XlatSocketProtocol(protocol)) == -1) return -1;
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  if (flags) LOCK(&m->system->exec_lock);
  if ((fildes = VfsSocket(family, type, protocol)) != -1) {
    if (fildes >= lim) {
      VfsClose(fildes);
      fildes = emfile();
    } else {
      FixupSock(fildes, flags);
      LOCK(&m->system->fds.lock);
      fd = AddFd(&m->system->fds, fildes,
                 O_RDWR | (flags & SOCK_CLOEXEC_LINUX ? O_CLOEXEC : 0) |
                     (flags & SOCK_NONBLOCK_LINUX ? O_NDELAY : 0));
      fd->socktype = type;
      UNLOCK(&m->system->fds.lock);
    }
  }
  if (flags) UNLOCK(&m->system->exec_lock);
  return fildes;
}

static int SysSocketpair(struct Machine *m, i32 family, i32 type, i32 protocol,
                         i64 pipefds_addr) {
  struct Fd *fd;
  u8 fds_linux[2][4];
  int rc, lim, flags, sysflags, fds[2];
  flags = type & (SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  type &= ~(SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  if ((type = XlatSocketType(type)) == -1) return -1;
  if ((family = XlatSocketFamily(family)) == -1) return -1;
  if ((protocol = XlatSocketProtocol(protocol)) == -1) return -1;
  if (!OsValid(m, pipefds_addr, sizeof(fds_linux), PROT_WRITE)) return -1;
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  if (flags) LOCK(&m->system->exec_lock);
  if ((rc = VfsSocketpair(family, type, protocol, fds)) != -1) {
    if (fds[0] >= lim || fds[1] >= lim) {
      VfsClose(fds[0]);
      VfsClose(fds[1]);
      rc = emfile();
    } else {
      FixupSock(fds[0], flags);
      FixupSock(fds[1], flags);
      LOCK(&m->system->fds.lock);
      sysflags = O_RDWR;
      if (flags & SOCK_CLOEXEC_LINUX) sysflags |= O_CLOEXEC;
      if (flags & SOCK_NONBLOCK_LINUX) sysflags |= O_NDELAY;
      unassert(fd = AddFd(&m->system->fds, fds[0], sysflags));
      fd->socktype = type;
      unassert(fd = AddFd(&m->system->fds, fds[1], sysflags));
      fd->socktype = type;
      UNLOCK(&m->system->fds.lock);
      Write32(fds_linux[0], fds[0]);
      Write32(fds_linux[1], fds[1]);
      unassert(!OsCopyOut(m, pipefds_addr, fds_linux, sizeof(fds_linux)));
    }
  }
  if (flags) UNLOCK(&m->system->exec_lock);
  return rc;
}

static u32 LoadAddrSize(struct Machine *m, i64 asa) {
  const u8 *p;
  if (asa && (p = (const u8 *)OsRead(m, asa, 4))) {
    return Read32(p);
  } else {
    return 0;
  }
}

static int StoreAddrSize(struct Machine *m, i64 asa, socklen_t len) {
  u8 buf[4];
  if (!asa) return 0;
  Write32(buf, len);
  return OsCopyOut(m, asa, buf, sizeof(buf));
}

static int LoadSockaddr(struct Machine *m, i64 sockaddr_addr, u32 sockaddr_size,
                        struct sockaddr_storage *out_sockaddr) {
  const struct sockaddr_linux *sockaddr_linux;
  if ((sockaddr_linux = (const struct sockaddr_linux *)OsRead(
           m, sockaddr_addr, sockaddr_size))) {
    return XlatSockaddrToHost(out_sockaddr, sockaddr_linux, sockaddr_size);
  } else {
    return -1;
  }
}

static int CheckSockaddr(struct Machine *m, i64 sockaddr_addr,
                         i64 sockaddr_size_addr) {
  const u8 *size;
  if (!sockaddr_size_addr) return 0;
  if (!(size = (const u8 *)OsReadWrite(m, sockaddr_size_addr, 4))) return -1;
  if ((i32)Read32(size) < 0) return einval();
  return 0;
}

static int StoreSockaddr(struct Machine *m, i64 sockaddr_addr,
                         i64 sockaddr_size_addr, const struct sockaddr *sa,
                         socklen_t salen) {
  int got;
  u32 avail;
  struct sockaddr_storage_linux ss;
  if (!sockaddr_addr) return 0;
  if (!sockaddr_size_addr) return 0;
  // the peer has no name, e.g. on a connected stream
  if (!salen) return StoreAddrSize(m, sockaddr_size_addr, 0);
  avail = LoadAddrSize(m, sockaddr_size_addr);
  if ((got = XlatSockaddrToLinux(&ss, sa, salen)) == -1) return -1;
  if (StoreAddrSize(m, sockaddr_size_addr, got) == -1) return -1;
  return OsCopyOut(m, sockaddr_addr, &ss, MIN(got, avail));
}

static int SysSocketName(struct Machine *m, i32 fildes, i64 sockaddr_addr,
                         i64 sockaddr_size_addr,
                         int SocketName(int, struct sockaddr *, socklen_t *)) {
  int rc;
  socklen_t addrlen;
  struct sockaddr_storage addr;
  addrlen = sizeof(addr);
  rc = SocketName(fildes, (struct sockaddr *)&addr, &addrlen);
  if (rc != -1) {
    if (StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                      (struct sockaddr *)&addr, addrlen) == -1) {
      rc = -1;
    }
  }
  return rc;
}

static int SysGetsockname(struct Machine *m, int fd, i64 aa, i64 asa) {
  return SysSocketName(m, fd, aa, asa, VfsGetsockname);
}

static int SysGetpeername(struct Machine *m, int fd, i64 aa, i64 asa) {
  return SysSocketName(m, fd, aa, asa, VfsGetpeername);
}

// A socket with a receive or send timeout ends an interrupted call of that
// direction with EINTR even under SA_RESTART (Linux's sock_intr_errno).
// Receive covers read, recv and accept. Send covers write, send and connect.
// The timeout belongs to the socket, which any number of descriptors may
// share through dup and fork, so nothing is remembered per descriptor: the
// socket is asked. It is asked before the call blocks, because Linux
// decides from the timeout in force when the wait began (the timeo the
// call loaded on entry). A timeout set or cleared through another
// descriptor while the call waits does not change what interrupting that
// wait does. Only sockets pay for the question.
static bool MayRestart(struct Machine *m, int fildes, bool send) {
#ifndef DISABLE_SOCKETS
  struct Fd *fd;
  bool socket;
  struct timeval tv = {0};
  socklen_t len = sizeof(tv);
  LOCK(&m->system->fds.lock);
  socket = (fd = GetFd(&m->system->fds, fildes)) && fd->socktype;
  UNLOCK(&m->system->fds.lock);
  if (socket && !VfsGetsockopt(fildes, SOL_SOCKET,
                               send ? SO_SNDTIMEO : SO_RCVTIMEO, &tv, &len)) {
    return !(tv.tv_sec || tv.tv_usec);
  }
#endif
  return true;
}

// A call on what may be a socket: its restart policy is settled first.
#define SOCKETCALL(send, x)                       \
  do {                                            \
    bool restart_ = MayRestart(m, fildes, send);  \
    INTERRUPTIBLE(restart_, x);                   \
  } while (0)

static int CheckFd(struct Machine *m, int fildes) {
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  fd = GetFd(&m->system->fds, fildes);
  UNLOCK(&m->system->fds.lock);
  if (!fd) return ebadf();
  return 0;
}

static int SysAccept4(struct Machine *m, i32 fildes, i64 sockaddr_addr,
                      i64 sockaddr_size_addr, i32 flags) {
  struct Fd *fd;
  socklen_t addrlen;
  int lim, newfd, socktype;
  struct sockaddr_storage addr;
  if (flags & ~(SOCK_CLOEXEC_LINUX | SOCK_NONBLOCK_LINUX)) return einval();
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    socktype = fd->socktype;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) {
    return -1;
  }
  if (!socktype) {
    errno = ENOTSOCK;
    return -1;
  }
  if (socktype != SOCK_STREAM) {
    // POSIX.1 and Linux require EOPNOTSUPP when called on a file
    // descriptor that doesn't support accepting, i.e. SOCK_STREAM,
    // but FreeBSD incorrectly returns EINVAL.
    return eopnotsupp();
  }
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  addrlen = sizeof(addr);
  SOCKETCALL(false,
                newfd = VfsAccept(fildes, (struct sockaddr *)&addr, &addrlen));
  if (newfd != -1) {
    if (newfd >= lim) {
      VfsClose(newfd);
      newfd = emfile();
    } else {
      FixupSock(newfd, flags);
      LOCK(&m->system->fds.lock);
      if (!(fd = GetFd(&m->system->fds, fildes)) ||
          !ForkFd(&m->system->fds, fd, newfd,
                  O_RDWR | (flags & SOCK_CLOEXEC_LINUX ? O_CLOEXEC : 0) |
                      (flags & SOCK_NONBLOCK_LINUX ? O_NDELAY : 0))) {
        VfsClose(newfd);
        newfd = -1;
      }
      UNLOCK(&m->system->fds.lock);
      if (newfd != -1) {
        StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                      (struct sockaddr *)&addr, addrlen);
      }
    }
  }
  return newfd;
}

static int XlatSendFlags(int flags, int socktype) {
  int supported, hostflags;
  supported = MSG_OOB_LINUX |        //
              MSG_DONTROUTE_LINUX |  //
              MSG_NOSIGNAL_LINUX |   //
#ifdef MSG_EOR
              MSG_EOR_LINUX |
#endif
              MSG_DONTWAIT_LINUX;
  if (flags & ~supported) {
    LOGF("unsupported %s flags %#x", "send", flags & ~supported);
    return einval();
  }
  hostflags = 0;
  if (flags & MSG_OOB_LINUX) {
    if (socktype != SOCK_STREAM) {
      return eopnotsupp();
    }
    hostflags |= MSG_OOB;
  }
  if (flags & MSG_DONTROUTE_LINUX) hostflags |= MSG_DONTROUTE;
  if (flags & MSG_DONTWAIT_LINUX) hostflags |= MSG_DONTWAIT;
#ifdef MSG_EOR
  if (flags & MSG_EOR_LINUX) hostflags |= MSG_EOR;
#endif
  return hostflags;
}

static int XlatRecvFlags(int flags) {
  int supported, hostflags;
  supported = MSG_OOB_LINUX |    //
              MSG_PEEK_LINUX |   //
              MSG_TRUNC_LINUX |  //
#ifndef DISABLE_NONPOSIX
              MSG_DONTWAIT_LINUX |      //
              MSG_CMSG_CLOEXEC_LINUX |  //
#endif
              MSG_WAITALL_LINUX;
  if (flags & ~supported) {
    LOGF("unsupported %s flags %#x", "recv", flags & ~supported);
    return einval();
  }
  hostflags = 0;
  if (flags & MSG_OOB_LINUX) hostflags |= MSG_OOB;
  if (flags & MSG_PEEK_LINUX) hostflags |= MSG_PEEK;
  if (flags & MSG_TRUNC_LINUX) hostflags |= MSG_TRUNC;
  if (flags & MSG_WAITALL_LINUX) hostflags |= MSG_WAITALL;
  if (flags & MSG_DONTWAIT_LINUX) hostflags |= MSG_DONTWAIT;
#ifdef MSG_CMSG_CLOEXEC
  if (flags & MSG_CMSG_CLOEXEC_LINUX) hostflags |= MSG_CMSG_CLOEXEC;
#endif
  return hostflags;
}

static int UnXlatMsgFlags(int flags) {
  int guestflags = 0;
  if (flags & MSG_OOB) {
    guestflags |= MSG_OOB_LINUX;
    flags &= ~MSG_OOB;
  }
  if (flags & MSG_PEEK) {
    guestflags |= MSG_PEEK_LINUX;
    flags &= ~MSG_PEEK;
  }
  if (flags & MSG_TRUNC) {
    guestflags |= MSG_TRUNC_LINUX;
    flags &= ~MSG_TRUNC;
  }
  if (flags & MSG_CTRUNC) {
    guestflags |= MSG_CTRUNC_LINUX;
    flags &= ~MSG_CTRUNC;
  }
  if (flags & MSG_WAITALL) {
    guestflags |= MSG_WAITALL_LINUX;
    flags &= ~MSG_WAITALL;
  }
  if (flags & MSG_DONTROUTE) {
    guestflags |= MSG_DONTROUTE_LINUX;
    flags &= ~MSG_DONTROUTE;
  }
#ifdef MSG_EOR
  if (flags & MSG_EOR) {
    guestflags |= MSG_EOR_LINUX;
    flags &= ~MSG_EOR;
  }
#endif
#ifdef MSG_CMSG_CLOEXEC
#ifndef DISABLE_NONPOSIX
  if (flags & MSG_CMSG_CLOEXEC) {
    guestflags |= MSG_CMSG_CLOEXEC_LINUX;
    flags &= ~MSG_CMSG_CLOEXEC;
  }
#endif
#endif
  if (flags) {
    LOGF("unsupported %s flags %#x", "msg", flags);
  }
  return guestflags;
}

// we need to handle any shutdown via pipeline explicitly
// because blink always puts SIGPIPE in the SIG_IGN state
static i64 HandleSigpipe(struct Machine *m, i64 rc, int flags) {
#ifndef __linux
  // TODO(jart): Should we just intercept shutdown() state instead?
  if (rc == -1 && errno == ENOTCONN) {
    errno = EPIPE;
  }
#endif
  if (rc == -1 && errno == EPIPE && !(flags & MSG_NOSIGNAL_LINUX) &&
      (m->sigmask & ((u64)1 << (SIGPIPE_LINUX - 1)))) {
    // firebox#NA6: Linux generates SIGPIPE for the writer even while it
    // blocks it, and it stays pending for sigwait or an unblock. A blocked
    // signal is never ignored at generation, SIG_IGN included: the
    // disposition is applied when it is delivered (ConsumeSignal drops it).
    LOCK(&m->system->sig_lock);
    EnqueueSignal(m, SIGPIPE_LINUX,
                  &(struct SigInfo){.code = SI_USER_LINUX,
                                    .pid = m->system->pid,
                                    .uid = getuid()});
    UNLOCK(&m->system->sig_lock);
    errno = EPIPE;
  } else if (rc == -1 && errno == EPIPE && !(flags & MSG_NOSIGNAL_LINUX)) {
    LOCK(&m->system->sig_lock);
    switch (m->system->hands[SIGPIPE_LINUX - 1].handler) {
      case SIG_IGN_LINUX:
        break;
      case SIG_DFL_LINUX:
        // init discards it and the write just fails (firebox#NA6)
        if (!IsDiscardedByInit(m->system, SIGPIPE_LINUX)) {
          TerminateSignal(m, SIGPIPE_LINUX, 0);
        }
        errno = EPIPE;
        break;
      default:
        m->interrupted = true;
        m->system->abi->result(m, -EPIPE_LINUX);
        // Linux sends it as the writer itself would (SI_USER, our pid)
        DeliverSignalInfo(m, SIGPIPE_LINUX,
                          &(struct SigInfo){.code = SI_USER_LINUX,
                                            .pid = m->system->pid,
                                            .uid = getuid()});
        break;
    }
    UNLOCK(&m->system->sig_lock);
  }
  return rc;
}

static bool IsSockAddrEmpty(const struct sockaddr *sa) {
  return (sa->sa_family == AF_INET &&
          !((const struct sockaddr_in *)sa)->sin_addr.s_addr) ||
         (sa->sa_family == AF_INET6 &&
          !Read64(((u8 *)&((struct sockaddr_in6 *)sa)->sin6_addr) + 0) &&
          !Read64(((u8 *)&((struct sockaddr_in6 *)sa)->sin6_addr) + 8));
}

// Operating systems like Linux let you sendmsg(buf, dest=0.0.0.0) where
// the empty destination address implies the source address. Other OSes,
// e.g. OpenBSD, do not implement this behavior. See also this Stack
// Exchange question: https://unix.stackexchange.com/a/419881/451352
static void EnsureSockAddrHasDestination(struct Machine *m, int fildes,
                                         struct sockaddr_storage *ss) {
#ifndef HAVE_SENDTO_ZERO
  struct Fd *fd;
  if (!IsSockAddrEmpty((const struct sockaddr *)ss)) return;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    if (ss->ss_family == fd->saddr.sa.sa_family) {
      if (ss->ss_family == AF_INET) {
        memcpy(&((struct sockaddr_in *)ss)->sin_addr, &fd->saddr.sin.sin_addr,
               sizeof(fd->saddr.sin.sin_addr));
      } else if (ss->ss_family == AF_INET6) {
        memcpy(&((struct sockaddr_in6 *)ss)->sin6_addr,
               &fd->saddr.sin6.sin6_addr, sizeof(fd->saddr.sin6.sin6_addr));
      } else {
        unassert(!"inconsistent code");
        __builtin_unreachable();
      }
    } else if (ss->ss_family == AF_INET) {
      // if we do socket() followed by connect(0.0.0.0) assume 127.0.0.1
      ((struct sockaddr_in *)ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
  }
  UNLOCK(&m->system->fds.lock);
#endif
}

static i64 SysSendto(struct Machine *m,  //
                     i32 fildes,         //
                     i64 bufaddr,        //
                     u64 buflen,         //
                     i32 flags,          //
                     i64 sockaddr_addr,  //
                     i32 sockaddr_size) {
  ssize_t rc;
  int socktype;
  struct Fd *fd;
  struct Iovs iv;
  struct msghdr msg;
  int len, hostflags;
  struct sockaddr_storage ss;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    socktype = fd->socktype;
  } else {
    socktype = 0;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return ebadf();
  if (sockaddr_size < 0) return einval();
  if ((hostflags = XlatSendFlags(flags, socktype)) == -1) return -1;
  memset(&msg, 0, sizeof(msg));
  // "If sendto() is used on a connection-mode socket, the arguments
  // dest_addr and addrlen are ignored." ──Quoth the Linux Programmer's
  // Manual § send(2). However FreeBSD behaves differently.
  if (socktype != SOCK_STREAM && sockaddr_size) {
    if ((len = LoadSockaddr(m, sockaddr_addr, sockaddr_size, &ss)) != -1) {
      msg.msg_namelen = len;
      EnsureSockAddrHasDestination(m, fildes, &ss);
    } else {
      return -1;
    }
    msg.msg_name = &ss;
  }
  InitIovs(&iv);
  if ((rc = AppendIovsReal(m, &iv, bufaddr, buflen, PROT_READ)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    SOCKETCALL(true, rc = VfsSendmsg(fildes, &msg, hostflags));
  }
  FreeIovs(&iv);
  return HandleSigpipe(m, rc, flags);
}

static i64 SysRecvfrom(struct Machine *m,  //
                       i32 fildes,         //
                       i64 bufaddr,        //
                       u64 buflen,         //
                       i32 flags,          //
                       i64 sockaddr_addr,  //
                       i64 sockaddr_size_addr) {
  ssize_t rc;
  int hostflags;
  struct Iovs iv;
  struct msghdr msg;
  struct sockaddr_storage addr;
  if ((hostflags = XlatRecvFlags(flags)) == -1) return -1;
  if (CheckFd(m, fildes) == -1) return -1;
  if (CheckSockaddr(m, sockaddr_addr, sockaddr_size_addr) == -1) return -1;
  memset(&msg, 0, sizeof(msg));
  if (sockaddr_addr && sockaddr_size_addr) {
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
  }
  InitIovs(&iv);
  if ((rc = AppendIovsReal(m, &iv, bufaddr, buflen, PROT_WRITE)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    SOCKETCALL(false, rc = VfsRecvmsg(fildes, &msg, hostflags));
    if (rc != -1) {
      StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                    (struct sockaddr *)msg.msg_name, msg.msg_namelen);
    }
  }
  FreeIovs(&iv);
  return rc;
}

#ifdef DISABLE_ANCILLARY
// Dropping control data without a word would tell the sender that its
// descriptor arrived, so sending any fails: descriptors and credentials with
// EOPNOTSUPP, all else (also IP_PKTINFO and the like, which linux takes) with
// EINVAL. An SCM_RIGHTS without a descriptor in it asks for nothing.
static int RefuseAncillary(struct Machine *m, const struct msghdr_linux *gm) {
  u64 i, len, size;
  bool refuse = false;
  struct cmsghdr_linux gcmsg;
  size = Read64(gm->controllen);
  if (size > INT_MAX) {
    errno = ENOBUFS;
    return -1;
  }
  for (i = 0; i + sizeof(gcmsg) <= size; i += ROUNDUP(len, 8)) {
    if (OsCopyIn(m, &gcmsg, Read64(gm->control) + i, sizeof(gcmsg)) == -1) {
      return -1;
    }
    len = Read64(gcmsg.len);
    if (len < sizeof(gcmsg) || len > size - i ||
        Read32(gcmsg.level) != SOL_SOCKET_LINUX ||
        (Read32(gcmsg.type) != SCM_RIGHTS_LINUX &&
         Read32(gcmsg.type) != SCM_CREDENTIALS_LINUX)) {
      return einval();
    }
    if (Read32(gcmsg.type) != SCM_RIGHTS_LINUX || len >= sizeof(gcmsg) + 4) {
      refuse = true;
    }
  }
  if (!refuse) return 0;
  LOGF("sending control data isn't supported");
  errno = EOPNOTSUPP;
  return -1;
}
#endif

static i64 SysSendmsg(struct Machine *m, i32 fildes, i64 msgaddr, i32 flags) {
  i32 len;
  int guestflags = flags;  // MSG_NOSIGNAL decides SIGPIPE (firebox#NA6)
  u64 iovlen;
  ssize_t rc;
  i64 iovaddr;
  int socktype;
  struct Fd *fd;
  struct Iovs iv;
  struct msghdr msg;
  struct sockaddr_storage ss;
  const struct msghdr_linux *gm;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    socktype = fd->socktype;
  } else {
    socktype = 0;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return ebadf();
  if ((flags = XlatSendFlags(flags, socktype)) == -1) return -1;
  if (!(gm = (const struct msghdr_linux *)OsRead(m, msgaddr, sizeof(*gm)))) {
    return -1;
  }
  memset(&msg, 0, sizeof(msg));
  if (socktype != SOCK_STREAM && (len = Read32(gm->namelen)) > 0) {
    if ((len = LoadSockaddr(m, Read64(gm->name), len, &ss)) == -1) {
      return -1;
    }
    EnsureSockAddrHasDestination(m, fildes, &ss);
    msg.msg_name = &ss;
    msg.msg_namelen = len;
  }
#ifndef DISABLE_ANCILLARY
  if (SendAncillary(m, &msg, gm) == -1) {
    return -1;
  }
#else
  if (RefuseAncillary(m, gm) == -1) return -1;
#endif
  iovaddr = Read64(gm->iov);
  iovlen = Read64(gm->iovlen);
  if (!iovlen || iovlen > IOV_MAX_LINUX) {
    errno = EMSGSIZE;
    return -1;
  }
  InitIovs(&iv);
  if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_READ)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    SOCKETCALL(true, rc = VfsSendmsg(fildes, &msg, flags));
  }
  FreeIovs(&iv);
  return HandleSigpipe(m, rc, guestflags);
}

static i64 SysRecvmsg(struct Machine *m, i32 fildes, i64 msgaddr, i32 flags) {
  ssize_t rc;
  int hostflags;
  u64 iovlen;
  i64 iovaddr;
  struct Iovs iv;
  struct msghdr msg;
  struct msghdr_linux gm;
  struct sockaddr_storage addr;
  if ((hostflags = XlatRecvFlags(flags)) == -1) return -1;
  if (CheckFd(m, fildes) == -1) return -1;
  if (OsCopyIn(m, &gm, msgaddr, sizeof(gm)) == -1) return -1;
  memset(&msg, 0, sizeof(msg));
  iovaddr = Read64(gm.iov);
  iovlen = Read64(gm.iovlen);
  if (!iovlen || iovlen > IOV_MAX_LINUX) {
    errno = EMSGSIZE;
    return -1;
  }
#ifndef DISABLE_ANCILLARY
  if (Read64(gm.controllen)) {
    msg.msg_control = AddToFreeList(m, calloc(1, kMaxAncillary));
    msg.msg_controllen = kMaxAncillary;
  }
#endif
  InitIovs(&iv);
  if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_WRITE)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    if (Read64(gm.name)) {
      memset(&addr, 0, sizeof(addr));
      msg.msg_name = &addr;
      msg.msg_namelen = sizeof(addr);
    }
    if (msg.msg_control) atomic_fetch_add(&m->system->fds.receiving, 1);
    SOCKETCALL(false, rc = VfsRecvmsg(fildes, &msg, hostflags));
    if (rc != -1) {
      // linux gives this flag back along with those of the message
      Write32(gm.flags, UnXlatMsgFlags(msg.msg_flags) |
                            (flags & MSG_CMSG_CLOEXEC_LINUX));
#ifndef DISABLE_ANCILLARY
      if (ReceiveAncillary(m, &gm, &msg, flags) == -1) rc = -1;
#else
      // room for control data is only an offer. the host wasn't given any,
      // so it says MSG_CTRUNC if it had to drop something
      Write64(gm.controllen, 0);
#endif
    }
    if (msg.msg_control) atomic_fetch_sub(&m->system->fds.receiving, 1);
    if (rc != -1) {
      unassert(OsCopyOut(m, msgaddr, &gm, sizeof(gm)) != -1);
      if (Read64(gm.name)) {
        StoreSockaddr(m, Read64(gm.name),
                      msgaddr + offsetof(struct msghdr_linux, namelen),
                      (struct sockaddr *)&addr, msg.msg_namelen);
      }
    }
  }
  FreeIovs(&iv);
  return rc;
}

static i64 SysSendmmsg(struct Machine *m, i32 fildes, i64 msgsaddr, u32 msgcnt,
                       i32 flags) {
  u32 i;
  i64 rc;
  u8 word[4];
  const struct mmsghdr_linux *msgs;
  if (!(msgs = (const struct mmsghdr_linux *)OsReadWrite(
            m, msgsaddr, msgcnt * sizeof(*msgs)))) {
    return -1;
  }
  for (i = 0; i < msgcnt; ++i) {
    if ((rc = SysSendmsg(m, fildes, msgsaddr + i * sizeof(*msgs), flags)) !=
        -1) {
      Write32(word, rc);
      unassert(OsCopyOut(m,
                               msgsaddr + i * sizeof(*msgs) +
                                   offsetof(struct mmsghdr_linux, len),
                               word, 4) != -1);
    } else {
      if (!i) return -1;
      if (errno == EINTR || errno == EWOULDBLOCK) break;
      LOGF("%s raised %s after doing work", "sendmmsg",
           DescribeHostErrno(errno));
      break;
    }
  }
  return i;
}

static i64 SysRecvmmsg(struct Machine *m, i32 fildes, i64 msgsaddr, u32 msgcnt,
                       i32 flags, i64 timeoutaddr) {
  u32 i;
  i64 rc;
  u8 word[4];
  i32 flags2;
  struct timespec_linux gt;
  const struct mmsghdr_linux *msgs;
  struct timespec ts, now, remain, deadline = {0};
  if (!(msgs = (const struct mmsghdr_linux *)OsReadWrite(
            m, msgsaddr, msgcnt * sizeof(*msgs)))) {
    return -1;
  }
  if (timeoutaddr) {
    if (LoadTimespecR(m, timeoutaddr, &ts) == -1) return -1;
    deadline = AddTime(GetTime(), ts);
  }
  for (i = 0; i < msgcnt; ++i) {
    flags2 = flags & ~MSG_WAITFORONE_LINUX;
    if ((flags & MSG_WAITFORONE_LINUX) && i) {
      flags2 |= MSG_DONTWAIT_LINUX;
    }
    if ((rc = SysRecvmsg(m, fildes, msgsaddr + i * sizeof(*msgs), flags2)) !=
        -1) {
      Write32(word, rc);
      unassert(OsCopyOut(m,
                               msgsaddr + i * sizeof(*msgs) +
                                   offsetof(struct mmsghdr_linux, len),
                               word, 4) != -1);
    } else {
      if (!i) return -1;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      // If an error occurs after at least one message has been
      // received, the call succeeds, and returns the number of messages
      // received. The error code is expected to be returned on a
      // subsequent call to recvmmsg(). In the current implementation,
      // however, the error code can be overwritten in the meantime by
      // an unrelated network event on a socket, for example an incoming
      // ICMP packet. ──Quoth the Linux Programmer's Manual § recvmmsg()
      LOGF("%s raised %s after doing work", "recvmmsg",
           DescribeHostErrno(errno));
      break;
    }
    // The timeout argument does not work as intended. The timeout is
    // checked only after the receipt of each datagram, so that if up to
    // vlen-1 datagrams are received before the timeout expires, but
    // then no further datagrams are received, the call will block
    // forever. ──Quoth the Linux Programmer's Manual § recvmmsg()
    if (timeoutaddr && CompareTime(GetTime(), deadline) >= 0) {
      break;
    }
  }
  if (timeoutaddr) {
    now = GetTime();
    if (CompareTime(now, deadline) >= 0) {
      remain = GetZeroTime();
    } else {
      remain = SubtractTime(deadline, now);
    }
    Write64(gt.sec, remain.tv_sec);
    Write64(gt.nsec, remain.tv_nsec);
    OsCopyOut(m, timeoutaddr, &gt, sizeof(gt));
  }
  return i;
}

static int SysConnectBind(struct Machine *m, i32 fildes, i64 sockaddr_addr,
                          u32 sockaddr_size,
                          int impl(int, const struct sockaddr *, socklen_t)) {
  int rc, len;
  struct Fd *fd;
  socklen_t addrlen;
  struct sockaddr_storage addr;
  if (CheckFd(m, fildes) == -1) return -1;
  if ((len = LoadSockaddr(m, sockaddr_addr, sockaddr_size, &addr)) != -1) {
    addrlen = len;
    if (impl == VfsConnect) {
      EnsureSockAddrHasDestination(m, fildes, &addr);
    }
  } else {
    return -1;
  }
  SOCKETCALL(impl == VfsConnect,
                (rc = impl(fildes, (const struct sockaddr *)&addr, addrlen)));
  if (rc != -1 && impl == VfsBind) {
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, fildes))) {
      memcpy(&fd->saddr, &addr, sizeof(fd->saddr));
    }
    UNLOCK(&m->system->fds.lock);
  }
  return rc;
}

static int SysBind(struct Machine *m, int fd, i64 aa, u32 as) {
  return SysConnectBind(m, fd, aa, as, VfsBind);
}

static int SysConnect(struct Machine *m, int fd, i64 aa, u32 as) {
  return SysConnectBind(m, fd, aa, as, VfsConnect);
}

static int UnXlatSocketType(int x) {
  if (x == SOCK_STREAM) return SOCK_STREAM_LINUX;
  if (x == SOCK_DGRAM) return SOCK_DGRAM_LINUX;
  LOGF("%s %d not supported yet", "socket type", x);
  return einval();
}

static int GetsockoptInt32(struct Machine *m, i32 fd, int level, int optname,
                           i64 optvaladdr, i64 optvalsizeaddr, int xlat(int)) {
  u8 *psize;
  u8 gval[4];
  int rc, val;
  socklen_t optvalsize;
  u32 optvalsize_linux;
  if (!(psize = (u8 *)OsReadWrite(m, optvalsizeaddr, 4))) return -1;
  optvalsize_linux = Read32(psize);
  if (!OsValid(m, optvaladdr, optvalsize_linux, PROT_WRITE)) return -1;
  optvalsize = sizeof(val);
  if ((rc = VfsGetsockopt(fd, level, optname, &val, &optvalsize)) != -1) {
    if ((val = xlat(val)) == -1) return -1;
    Write32(gval, val);
    OsCopyOut(m, optvaladdr, &gval, MIN(sizeof(gval), optvalsize_linux));
    Write32(psize, sizeof(gval));
  }
  return rc;
}

static int SetsockoptLinger(struct Machine *m, i32 fildes, i64 optvaladdr,
                            u32 optvalsize) {
  struct linger hl;
  const struct linger_linux *gl;
  if (optvalsize < sizeof(*gl)) return einval();
  if (!(gl =
            (const struct linger_linux *)OsRead(m, optvaladdr, sizeof(*gl)))) {
    return -1;
  }
  hl.l_onoff = (i32)Read32(gl->onoff);
  hl.l_linger = (i32)Read32(gl->linger);
  return VfsSetsockopt(fildes, SOL_SOCKET, SO_LINGER_, &hl, sizeof(hl));
}

static int GetsockoptLinger(struct Machine *m, i32 fd, i64 optvaladdr,
                            i64 optvalsizeaddr) {
  int rc;
  u8 *psize;
  struct linger hl;
  socklen_t optvalsize;
  u32 optvalsize_linux;
  struct linger_linux gl;
  if (!(psize = (u8 *)OsReadWrite(m, optvalsizeaddr, 4))) return -1;
  optvalsize_linux = Read32(psize);
  if (!OsValid(m, optvaladdr, optvalsize_linux, PROT_WRITE)) return -1;
  optvalsize = sizeof(hl);
  if ((rc = VfsGetsockopt(fd, SOL_SOCKET, SO_LINGER_, &hl, &optvalsize)) !=
      -1) {
    Write32(gl.onoff, hl.l_onoff);
    Write32(gl.linger, hl.l_linger);
    OsCopyOut(m, optvaladdr, &gl, MIN(sizeof(gl), optvalsize_linux));
    Write32(psize, sizeof(gl));
  }
  return rc;
}

static int SysSetsockopt(struct Machine *m, i32 fildes, i32 level, i32 optname,
                         i64 optvaladdr, u32 optvalsize) {
  int rc;
  void *optval;
  int syslevel, sysoptname;
  switch (level) {
    case SOL_SOCKET_LINUX:
      switch (optname) {
        case SO_LINGER_LINUX:
          return SetsockoptLinger(m, fildes, optvaladdr, optvalsize);
        default:
          break;
      }
      break;
    default:
      break;
  }
  if (optvalsize > 256) return einval();
  if (XlatSocketLevel(level, &syslevel) == -1) return -1;
  if ((sysoptname = XlatSocketOptname(level, optname)) == -1) return -1;
  if (!(optval = OsRead(m, optvaladdr, optvalsize))) return -1;
  rc = VfsSetsockopt(fildes, syslevel, sysoptname, optval, optvalsize);
  return rc;
}

static int SysGetsockopt(struct Machine *m, i32 fildes, i32 level, i32 optname,
                         i64 optvaladdr, i64 optvalsizeaddr) {
  int rc;
  void *optval;
  socklen_t optvalsize;
  u8 optvalsize_linux[4];
  int syslevel, sysoptname;
  switch (level) {
    case SOL_SOCKET_LINUX:
      switch (optname) {
        case SO_TYPE_LINUX:
          return GetsockoptInt32(m, fildes, SOL_SOCKET, SO_TYPE, optvaladdr,
                                 optvalsizeaddr, UnXlatSocketType);
        case SO_ERROR_LINUX:
          return GetsockoptInt32(m, fildes, SOL_SOCKET, SO_ERROR, optvaladdr,
                                 optvalsizeaddr, XlatErrno);
        case SO_LINGER_LINUX:
          return GetsockoptLinger(m, fildes, optvaladdr, optvalsizeaddr);
        default:
          break;
      }
      break;
    default:
      break;
  }
  if (XlatSocketLevel(level, &syslevel) == -1) return -1;
  if ((sysoptname = XlatSocketOptname(level, optname)) == -1) return -1;
  if (OsCopyIn(m, optvalsize_linux, optvalsizeaddr,
                       sizeof(optvalsize_linux)) == -1) {
    return -1;
  }
  optvalsize = Read32(optvalsize_linux);
  if (optvalsize > 256) return einval();
  if (!(optval = AddToFreeList(m, calloc(1, optvalsize)))) return -1;
  rc = VfsGetsockopt(fildes, syslevel, sysoptname, optval, &optvalsize);
  Write32(optvalsize_linux, optvalsize);
  OsCopyOut(m, optvaladdr, optval, optvalsize);
  OsCopyOut(m, optvalsizeaddr, optvalsize_linux,
                  sizeof(optvalsize_linux));
  return rc;
}

static i64 SysRead(struct Machine *m, i32 fildes, i64 addr, u64 size) {
  i64 rc;
  int oflags;
  struct Fd *fd;
  struct Iovs iv;
#ifdef BLINK_A64
  struct GuestProc *proc = 0;
#endif
  ssize_t (*readv_impl)(int, const struct iovec *, int);
  if (size > NUMERIC_MAX(size_t)) return eoverflow();
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(readv_impl = fd->cb->readv);
#ifdef BLINK_A64
    if ((proc = fd->proc)) ++proc->refs;
#endif
    oflags = fd->oflags;
  } else {
    readv_impl = 0;
    oflags = 0;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return -1;
  if ((oflags & O_ACCMODE) == O_WRONLY) return ebadf();
#ifdef BLINK_A64
  if (proc) return ReadGuestProc(m, fildes, proc, addr, size, -1, false);
#endif
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_WRITE)) != -1) {
      SOCKETCALL(false, rc = readv_impl(fildes, iv.p, iv.i));
      if (rc != -1) SetWriteAddr(m, addr, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysWrite(struct Machine *m, i32 fildes, i64 addr, u64 size) {
  i64 rc, position;
  int oflags;
  struct Fd *fd;
  struct Iovs iv;
  ssize_t (*writev_impl)(int, const struct iovec *, int);
  if (size > NUMERIC_MAX(size_t)) return eoverflow();
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(writev_impl = fd->cb->writev);
    oflags = fd->oflags;
  } else {
    writev_impl = 0;
    oflags = 0;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return -1;
  if ((oflags & O_ACCMODE) == O_RDONLY) return ebadf();
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_READ)) != -1) {
      position = FileBeforeWrite(m->system, fildes);
      SOCKETCALL(true, rc = writev_impl(fildes, iv.p, iv.i));
      if (rc != -1) SetReadAddr(m, addr, rc);
      if (rc > 0) FileWritten(m->system, fildes, position, -1, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return HandleSigpipe(m, rc, 0);
}

// FreeBSD doesn't do access mode check on read/write to pipes.
// Cygwin generally doesn't do access checks or is inconsistent.
static long CheckFdAccess(struct Machine *m, i32 fildes, bool writable,
                          int errno_if_check_fails) {
  int oflags;
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    oflags = fd->oflags;
  } else {
    oflags = 0;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return -1;
  if ((writable && ((oflags & O_ACCMODE) == O_RDONLY)) ||
      (!writable && ((oflags & O_ACCMODE) == O_WRONLY))) {
    errno = errno_if_check_fails;
    return -1;
  }
  return 0;
}

static i64 SysPread(struct Machine *m, i32 fildes, i64 addr, u64 size,
                    u64 offset) {
  ssize_t rc;
  struct Iovs iv;
  if (size > NUMERIC_MAX(size_t)) return eoverflow();
  if (CheckFdAccess(m, fildes, false, EBADF) == -1) return -1;
#ifdef BLINK_A64
  LOCK(&m->system->fds.lock);
  struct Fd *fd = GetFd(&m->system->fds, fildes);
  struct GuestProc *proc = fd ? fd->proc : 0;
  if (proc) ++proc->refs;
  UNLOCK(&m->system->fds.lock);
  if (proc) return ReadGuestProc(m, fildes, proc, addr, size, (i64)offset < 0 ? -2 : (i64)offset, false);
#endif
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_WRITE)) != -1) {
      RESTARTABLE(rc = VfsPreadv(fildes, iv.p, iv.i, offset));
      if (rc != -1) SetWriteAddr(m, addr, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysPwrite(struct Machine *m, i32 fildes, i64 addr, u64 size,
                     u64 offset) {
  ssize_t rc;
  struct Iovs iv;
  if (size > NUMERIC_MAX(size_t)) return eoverflow();
  if (CheckFdAccess(m, fildes, true, EBADF) == -1) return -1;
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_READ)) != -1) {
      FileBeforeWrite(m->system, fildes);
      RESTARTABLE(rc = VfsPwritev(fildes, iv.p, iv.i, offset));
      if (rc != -1) SetReadAddr(m, addr, rc);
      if (rc > 0) FileWritten(m->system, fildes, -1, offset, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static int SysFsync(struct Machine *, i32);
static int SysFdatasync(struct Machine *, i32);

// Decides whether preadv2() or pwritev2() may honor these flags, with the
// errors Linux gives. A flag that can't be honored is refused, never ignored.
// A check of O_NONBLOCK or O_APPEND here would prove nothing: another thread
// or process can change either before the read or write that follows.
//
// - RWF_HIPRI is a polling hint and RWF_[D]SYNC only matters to writes, so
//   Linux accepts them everywhere, and here SyncWrite() does the syncing.
// - RWF_NOWAIT promises not to block. The host can promise that for a socket,
//   by MSG_DONTWAIT, and for nothing else. Linux too refuses it for terminals,
//   FIFOs and many filesystems, with EOPNOTSUPP, which callers take as a cue to
//   poll and read.
// - RWF_APPEND and RWF_NOAPPEND choose where one write to a file goes. The
//   host only knows O_APPEND. They mean nothing to a read or a stream.
static int CheckRwFlags(struct Machine *m, i32 fildes, bool issocket,
                        i64 offset, u32 flags, bool writing) {
  struct stat st;
  if (!flags) return 0;
  if (offset != -1 && VfsSeek(fildes, 0, SEEK_CUR) == -1) return -1;
  if (flags & ~(RWF_HIPRI_LINUX | RWF_DSYNC_LINUX | RWF_SYNC_LINUX |
                RWF_NOWAIT_LINUX | RWF_APPEND_LINUX | RWF_NOAPPEND_LINUX |
                RWF_NOSIGNAL_LINUX)) {
    return eopnotsupp();
  }
  if ((flags & RWF_APPEND_LINUX) && (flags & RWF_NOAPPEND_LINUX)) {
    return einval();
  }
  if ((flags & RWF_NOWAIT_LINUX) && !issocket) return eopnotsupp();
  if (writing && (flags & (RWF_APPEND_LINUX | RWF_NOAPPEND_LINUX)) &&
      !VfsFstat(fildes, &st) && S_ISREG(st.st_mode)) {
    return eopnotsupp();
  }
  return 0;
}

// Makes a pwritev2() with RWF_DSYNC or RWF_SYNC durable before it returns.
static i64 SyncWrite(struct Machine *m, i32 fildes, u32 flags, i64 rc) {
  struct stat st;
  if (rc <= 0 || !(flags & (RWF_DSYNC_LINUX | RWF_SYNC_LINUX))) return rc;
  if (VfsFstat(fildes, &st) == -1 || !S_ISREG(st.st_mode)) return rc;
  if ((flags & RWF_SYNC_LINUX ? SysFsync(m, fildes)
                              : SysFdatasync(m, fildes)) == -1) {
    return -1;
  }
  return rc;
}

// The flags are the sixth argument. The fifth is the high half of the
// position, which 64-bit Linux ignores: the fourth holds all of it.
static i64 SysPreadv2(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                      i64 offset, i64 offset_hi, u32 flags) {
  i64 rc;
  int oflags;
  bool issocket;
  struct Fd *fd;
  struct Iovs iv;
#ifndef DISABLE_SOCKETS
  struct msghdr msg;
#endif
#ifdef BLINK_A64
  struct GuestProc *proc = 0;
#endif
  ssize_t (*readv_impl)(int, const struct iovec *, int);
  if (offset < -1) return einval();
  if (iovlen > IOV_MAX_LINUX) return einval();
  if (offset > NUMERIC_MAX(off_t)) return eoverflow();
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(readv_impl = fd->cb->readv);
#ifdef BLINK_A64
    if ((proc = fd->proc) && !(flags & ~RWF_HIPRI_LINUX)) ++proc->refs;
#endif
    oflags = fd->oflags;
    issocket = !!fd->socktype;
  } else {
    readv_impl = 0;
    oflags = 0;
    issocket = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return -1;
  if ((oflags & O_ACCMODE) == O_WRONLY) return ebadf();
#ifdef BLINK_A64
  if (proc && !(flags & ~RWF_HIPRI_LINUX)) {
    return ReadGuestProc(m, fildes, proc, iovaddr, iovlen, offset, true);
  }
  if (proc) flags = -1;  // it refuses all other flags, once the vector is read
#endif
  if (iovlen) {
    InitIovs(&iv);
    if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_WRITE)) != -1) {
      if (iv.i) {
        if (CheckRwFlags(m, fildes, issocket, offset, flags, false) == -1) {
          rc = -1;
#ifndef DISABLE_SOCKETS
        } else if (issocket && (flags & RWF_NOWAIT_LINUX)) {
          memset(&msg, 0, sizeof(msg));
          msg.msg_iov = iv.p;
          msg.msg_iovlen = iv.i;
          SOCKETCALL(false, rc = VfsRecvmsg(fildes, &msg, MSG_DONTWAIT));
#endif
        } else if (offset == -1) {
          SOCKETCALL(false, rc = readv_impl(fildes, iv.p, iv.i));
        } else {
          RESTARTABLE(rc = VfsPreadv(fildes, iv.p, iv.i, offset));
        }
      } else {
        rc = 0;
      }
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysPwritev2(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                       i64 offset, i64 offset_hi, u32 flags) {
  i64 rc;
  int oflags;
  bool issocket;
  struct Fd *fd;
  struct Iovs iv;
#ifndef DISABLE_SOCKETS
  struct msghdr msg;
#endif
  ssize_t (*writev_impl)(int, const struct iovec *, int);
  int sigpipeflags = flags & RWF_NOSIGNAL_LINUX ? MSG_NOSIGNAL_LINUX : 0;
  if (offset < -1) return einval();
  if (iovlen > IOV_MAX_LINUX) return einval();
  if (offset > NUMERIC_MAX(off_t)) return eoverflow();
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(writev_impl = fd->cb->writev);
    oflags = fd->oflags;
    issocket = !!fd->socktype;
  } else {
    writev_impl = 0;
    oflags = 0;
    issocket = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return -1;
  if ((oflags & O_ACCMODE) == O_RDONLY) return ebadf();
  if (iovlen) {
    InitIovs(&iv);
    if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_READ)) != -1) {
      if (iv.i) {
        if (CheckRwFlags(m, fildes, issocket, offset, flags, true) == -1) {
          rc = -1;
#ifndef DISABLE_SOCKETS
        } else if (issocket && (flags & RWF_NOWAIT_LINUX)) {
          memset(&msg, 0, sizeof(msg));
          msg.msg_iov = iv.p;
          msg.msg_iovlen = iv.i;
          SOCKETCALL(true, rc = VfsSendmsg(fildes, &msg, MSG_DONTWAIT));
          rc = HandleSigpipe(m, rc, sigpipeflags);
#endif
        } else {
          i64 position = FileBeforeWrite(m->system, fildes);
          if (offset == -1) {
            SOCKETCALL(true, rc = writev_impl(fildes, iv.p, iv.i));
            rc = HandleSigpipe(m, rc, sigpipeflags);
          } else {
            RESTARTABLE(rc = VfsPwritev(fildes, iv.p, iv.i, offset));
          }
          if (rc > 0) FileWritten(m->system, fildes, position, offset, rc);
        }
        rc = SyncWrite(m, fildes, flags, rc);
      } else {
        rc = 0;
      }
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysReadv(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen) {
  return SysPreadv2(m, fildes, iovaddr, iovlen, -1, 0, 0);
}

static i64 SysWritev(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen) {
  return SysPwritev2(m, fildes, iovaddr, iovlen, -1, 0, 0);
}

static i64 SysPreadv(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                     i64 offset) {
  if (offset < 0) return einval();
  return SysPreadv2(m, fildes, iovaddr, iovlen, offset, 0, 0);
}

static i64 SysPwritev(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                      i64 offset) {
  if (offset < 0) return einval();
  return SysPwritev2(m, fildes, iovaddr, iovlen, offset, 0, 0);
}

static i64 SysSendfile(struct Machine *m, i32 out_fd, i32 in_fd, i64 offsetaddr,
                       u64 count) {
  int err;
  i64 position;
  u64 toto, offset;
  ssize_t got, sent, wrote;
  u8 *buf, *offsetp = 0;
  size_t chunk, maxchunk = 16384;
  if (CheckFdAccess(m, out_fd, true, EBADF) == -1) return -1;
  if (CheckFdAccess(m, in_fd, false, EBADF) == -1) return -1;
  if (offsetaddr && !(offsetp = (u8 *)OsReadWrite(m, offsetaddr, 8))) return -1;
  if (!(buf = (u8 *)AddToFreeList(m, malloc(maxchunk)))) return -1;
  if (offsetp) {
    offset = Read64(offsetp);
    if ((i64)offset < 0) return einval();
    if (Read64(offsetp) + count < count ||
        Read64(offsetp) + count > NUMERIC_MAX(off_t)) {
      return eoverflow();
    }
  }
  position = FileBeforeWrite(m->system, out_fd);
#ifdef BLINK_A64
  {
    struct Fd *fd;
    struct GuestProc *proc = 0;
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, in_fd)) && (proc = fd->proc)) ++proc->refs;
    UNLOCK(&m->system->fds.lock);
    if (proc) {
      i64 rc = SendGuestProc(m, in_fd, proc, out_fd, offsetp, count);
      if (rc > 0) FileWritten(m->system, out_fd, position, -1, rc);
      return rc;
    }
  }
#endif
  for (toto = 0; toto < count;) {
    chunk = MIN(count - toto, maxchunk);
    if (offsetp) {
      got = VfsPread(in_fd, buf, chunk, offset + toto);
    } else {
      got = VfsRead(in_fd, buf, chunk);
    }
    if (got == -1) goto OnFailure;
    if (got == 0) break;
    // A socket or pipe can take less than we have, and then nothing more. The
    // program goes on from the offset or the file position, so these count
    // what was sent, not what was read.
    for (sent = 0; sent < got; sent += wrote) {
      if ((wrote = VfsWrite(out_fd, buf + sent, got - sent)) == -1) {
        if (!offsetp) {
          err = errno;
          VfsSeek(in_fd, sent - got, SEEK_CUR);
          errno = err;
        }
        goto OnFailure;
      }
      toto += wrote;
      if (offsetp) Write64(offsetp, offset + toto);
    }
  }
  if (toto) FileWritten(m->system, out_fd, position, -1, toto);
  return toto;
OnFailure:
  if (toto) {
    FileWritten(m->system, out_fd, position, -1, toto);
    LOGF("sendfile() partial failure: %s", DescribeHostErrno(errno));
    return toto;
  } else {
    return -1;
  }
}

static int UnXlatDt(int x) {
#ifndef DT_UNKNOWN
  return DT_UNKNOWN_LINUX;
#else
  switch (x) {
    XLAT(DT_UNKNOWN, DT_UNKNOWN_LINUX);
    XLAT(DT_FIFO, DT_FIFO_LINUX);
    XLAT(DT_CHR, DT_CHR_LINUX);
    XLAT(DT_DIR, DT_DIR_LINUX);
    XLAT(DT_BLK, DT_BLK_LINUX);
    XLAT(DT_REG, DT_REG_LINUX);
    XLAT(DT_LNK, DT_LNK_LINUX);
    XLAT(DT_SOCK, DT_SOCK_LINUX);
    default:
      __builtin_unreachable();
  }
#endif
}

// Whether `name` in directory `dir` is a descriptor of Blink's own in the list
// of this process's descriptors. The program doesn't have it and can't close it.
static bool IsOwnFdEntry(const struct stat *dir, const char *name) {
  struct stat st;
  int fildes = atoi(name);
  return (IsErrorFd(fildes) || IsLogFd(fildes)) &&
         !VfsStat(AT_FDCWD, "/proc/self/fd", &st, 0) &&
         st.st_dev == dir->st_dev && st.st_ino == dir->st_ino;
}

static bool OpenDirstream(struct Fd *fd) {
  if (fd->dirstream) return true;
  if (!(fd->dirstream = VfsOpendir(fd->fildes))) return false;
#ifdef HAVE_SEEKDIR
  if (fd->dirpos) VfsSeekdir(fd->dirstream, fd->dirpos);  // see ResetFds
#endif
  return true;
}

static i64 Getdents(struct Machine *m, i32 fildes, i64 addr, i64 size,
                    struct Fd *fd) {
  i64 i;
  int type;
  off_t off;
  int reclen;
  size_t len;
  struct stat st;
  struct dirent *ent;
  struct dirent_linux rec;
  if (size < sizeof(rec) - sizeof(rec.name)) return einval();
  if ((fd->oflags & O_DIRECTORY) != O_DIRECTORY) return enotdir();
  if (!OsValid(m, addr, size, PROT_WRITE)) return -1;
  if (VfsFstat(fildes, &st) || !st.st_nlink) return enoent();
  if (!OpenDirstream(fd)) return -1;
  for (i = 0; !i || i + sizeof(rec) <= size; i += reclen) {
#ifdef HAVE_SEEKDIR
    long before = VfsTelldir(fd->dirstream);
#endif
    if (!(ent = VfsReaddir(fd->dirstream))) break;
    // d_off is where the entry after this one is.
    // telldir() can actually return negative on ARM/MIPS/i386
#ifdef HAVE_SEEKDIR
    fd->dirpos = off = VfsTelldir(fd->dirstream);
#else
    off = -1;
#endif
    len = strlen(ent->d_name);
    if (len + 1 > sizeof(rec.name)) {
      LOGF("ignoring %zu byte d_name: %s", len, ent->d_name);
      reclen = 0;
      continue;
    }
    if (IsOwnFdEntry(&st, ent->d_name)) {
      reclen = 0;
      continue;
    }
#ifdef DT_UNKNOWN
    type = UnXlatDt(ent->d_type);
#else
    struct stat st;
    if (fstatat(fd->fildes, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
      LOGF("getdents() fstatat(%d, %s) failed: %s", fd->fildes, ent->d_name,
           DescribeHostErrno(errno));
      type = DT_UNKNOWN_LINUX;
    } else {
      if (S_ISDIR(st.st_mode)) {
        type = DT_DIR_LINUX;
      } else if (S_ISCHR(st.st_mode)) {
        type = DT_CHR_LINUX;
      } else if (S_ISBLK(st.st_mode)) {
        type = DT_BLK_LINUX;
      } else if (S_ISFIFO(st.st_mode)) {
        type = DT_FIFO_LINUX;
      } else if (S_ISLNK(st.st_mode)) {
        type = DT_LNK_LINUX;
      } else if (S_ISSOCK(st.st_mode)) {
        type = DT_SOCK_LINUX;
      } else if (S_ISREG(st.st_mode)) {
        type = DT_REG_LINUX;
      } else {
        LOGF("unknown st_mode %d", st.st_mode);
        type = DT_UNKNOWN_LINUX;
      }
    }
#endif
    reclen = ROUNDUP(8 + 8 + 2 + 1 + len + 1, 8);
    if (reclen > size) {  // only the first one can be too long, see above
#ifdef HAVE_SEEKDIR
      VfsSeekdir(fd->dirstream, before);
      fd->dirpos = before;
#endif
      return einval();
    }
    memset(&rec, 0, sizeof(rec));
    Write64(rec.ino, ent->d_ino);
    Write64(rec.off, off);
    Write16(rec.reclen, reclen);
    Write8(rec.type, type);
    strcpy(rec.name, ent->d_name);
    OsCopyOut(m, addr + i, &rec, reclen);
  }
  return i;
}

static i64 SysGetdents(struct Machine *m, i32 fildes, i64 addr, i64 size) {
  i64 rc;
  struct Fd *fd;
  if (!(fd = GetAndLockFd(m, fildes))) return -1;
  rc = Getdents(m, fildes, addr, size, fd);
  UnlockFd(fd);
  return rc;
}

static int SysSetTidAddress(struct Machine *m, i64 ctid) {
  m->ctid = ctid;
  return m->tid;
}

static int SysFadvise(struct Machine *m, u32 fd, u64 offset, u64 len,
                      i32 advice) {
  return 0;
}

static i64 SysLseek(struct Machine *m, i32 fildes, i64 offset, int whence) {
  i64 rc;
  struct Fd *fd;
  if (offset > NUMERIC_MAX(off_t)) return eoverflow();
  if (offset < -NUMERIC_MAX(off_t) - 1) return eoverflow();
#ifdef BLINK_A64
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes)) && fd->proc) {
    // the host descriptor keeps the offset; a record has no end to seek from
    rc = whence == SEEK_SET_LINUX || whence == SEEK_CUR_LINUX
             ? VfsSeek(fildes, offset, XlatWhence(whence))
             : einval();
    UNLOCK(&m->system->fds.lock);
    return rc;
  }
  UNLOCK(&m->system->fds.lock);
#endif
  if (!(fd = GetAndLockFd(m, fildes))) return -1;
  if (fd->dirpos && !OpenDirstream(fd)) {
    rc = -1;
  } else if (!fd->dirstream) {
    rc = VfsSeek(fd->fildes, offset, XlatWhence(whence));
  } else if (whence == SEEK_SET_LINUX) {
    if (!offset) {
      VfsRewinddir(fd->dirstream);
      fd->dirpos = 0;
      rc = 0;
    } else {
#ifdef HAVE_SEEKDIR
      VfsSeekdir(fd->dirstream, offset);
      fd->dirpos = offset;
      rc = offset;
#else
      LOGF("host platform doesn't support seekdir()");
      rc = enotsup();
#endif
    }
#ifdef HAVE_SEEKDIR
  } else if (whence == SEEK_CUR_LINUX && !offset) {
    rc = VfsTelldir(fd->dirstream);
#endif
  } else {
    rc = einval();
  }
  UnlockFd(fd);
  return rc;
}

static i64 SysFtruncate(struct Machine *m, i32 fildes, i64 length) {
  i64 rc;
  if (length < 0) return einval();
  if (length > NUMERIC_MAX(off_t)) return eoverflow();
  if (CheckFdAccess(m, fildes, true, EINVAL) == -1) return -1;
  FileBeforeWrite(m->system, fildes);
  RESTARTABLE(rc = VfsFtruncate(fildes, length));
  if (!rc) FileMayHaveShrunk(m->system, fildes);
  if (!rc) FileWritten(m->system, fildes, -1, length, INT64_MAX);
  return rc;
}

static int XlatFaccessatFlags(int x) {
  int res = 0;
  if (x & AT_EACCESS_LINUX) {
#if !defined(__EMSCRIPTEN__) && !defined(__CYGWIN__)
    res |= AT_EACCESS;
#endif
    x &= ~AT_EACCESS_LINUX;
  }
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
  if (x) {
    LOGF("%s() flags %d not supported", "faccessat", x);
    return -1;
  }
  return res;
}

/* firebox#J1B: on Linux, /proc/self/exe is a link to the program the process
   runs. Under blink that program is the guest's, but with the VFS compiled
   out every path goes to the host, which answers for blink itself. Returns
   the guest program's absolute path when `path` names this process's exe
   link, else `path`. Only callers that follow the link may use it. */
const char *GuestExeAlias(struct Machine *m, const char *path) {
  char self[32];
  const char *exe = m->system->elf.exe;
  if (!path || !exe || strncmp(path, "/proc/", 6)) return path;
  if (!strcmp(path + 6, "self/exe") || !strcmp(path + 6, "thread-self/exe")) {
    return exe;
  }
  snprintf(self, sizeof(self), "/proc/%d/exe", (int)getpid());
  return strcmp(path, self) ? path : exe;
}

static int SysFaccessat2(struct Machine *m, i32 dirfd, i64 path, i32 mode,
                         i32 flags) {
  const char *s;
  if (!(s = OsString(m, path))) return -1;
  if (!(flags & AT_SYMLINK_NOFOLLOW_LINUX)) s = GuestExeAlias(m, s);
  return VfsAccess(GetDirFildes(dirfd), s, XlatAccess(mode),
                   XlatFaccessatFlags(flags));
}

static int SysFaccessat(struct Machine *m, i32 dirfd, i64 path, i32 mode) {
  return SysFaccessat2(m, dirfd, path, mode, 0);
}

static int SysFstat(struct Machine *m, i32 fd, i64 staddr) {
  int rc;
  struct stat st;
  if ((rc = VfsFstat(fd, &st)) != -1) {
    if (m->system->abi->put_stat(m, staddr, &st) == -1) rc = -1;
  }
  return rc;
}

static int XlatFstatatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
#ifndef DISABLE_NONPOSIX
  if (x & AT_NO_AUTOMOUNT_LINUX) {
#if defined(AT_NO_AUTOMOUNT) && defined(DISABLE_VFS)
    res |= AT_NO_AUTOMOUNT;
#endif
    x &= ~AT_NO_AUTOMOUNT_LINUX;
  }
#endif
  if (x) {
    LOGF("%s() flags %d not supported", "fstatat", x);
    return -1;
  }
  return res;
}

static int SysFstatat(struct Machine *m, i32 dirfd, i64 pathaddr, i64 staddr,
                      i32 flags) {
  int rc;
  struct stat st;
  const char *path;
  if (!(path = OsString(m, pathaddr))) return -1;
#ifndef DISABLE_NONPOSIX
  if (flags & AT_EMPTY_PATH_LINUX) {
    flags &= ~AT_EMPTY_PATH_LINUX;
    if (!*path) {
      if (flags) {
        LOGF("%s() flags %d not supported", "fstatat(AT_EMPTY_PATH)", flags);
        return -1;
      }
      return SysFstat(m, dirfd, staddr);
    }
  }
#endif
  if (!(flags & AT_SYMLINK_NOFOLLOW_LINUX)) path = GuestExeAlias(m, path);
  if ((rc = VfsStat(GetDirFildes(dirfd), path, &st, XlatFstatatFlags(flags))) !=
      -1) {
    if (m->system->abi->put_stat(m, staddr, &st) == -1) rc = -1;
  }
  return rc;
}

// statx (firebox#TJA): fstatat's answer in statx's layout. stx_mask names
// what was filled, and so only the basic stats are claimed: Blink knows no
// birth time and no mount id, and a caller that asks for them learns that
// from the mask, as statx defines (Codex's bwrap asks for STATX_MNT_ID). No
// attribute is claimed either. Before, statx was ENOSYS.
static int SysStatx(struct Machine *m, i32 dirfd, i64 pathaddr, i32 flags,
                    u32 mask, i64 bufaddr) {
  u8 b[256];
  u64 dev, rdev;
  struct stat st;
  const char *path;
  const int kSyncType = 0x6000;  // AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC
  if (flags & ~(AT_SYMLINK_NOFOLLOW_LINUX | AT_NO_AUTOMOUNT_LINUX |
                AT_EMPTY_PATH_LINUX | kSyncType)) {
    return einval();
  }
  if ((flags & kSyncType) == kSyncType) return einval();
  if (mask & 0x80000000u) return einval();  // STATX__RESERVED
  if (!(path = OsString(m, pathaddr))) return -1;
  if (!*path) {
    if (!(flags & AT_EMPTY_PATH_LINUX)) return enoent();
    if (dirfd == AT_FDCWD_LINUX) {
      if (VfsStat(AT_FDCWD, ".", &st, 0) == -1) return -1;
    } else if (VfsFstat(dirfd, &st) == -1) {
      return -1;
    }
  } else {
    if (!(flags & AT_SYMLINK_NOFOLLOW_LINUX)) path = GuestExeAlias(m, path);
    if (VfsStat(GetDirFildes(dirfd), path, &st,
                XlatFstatatFlags(flags & AT_SYMLINK_NOFOLLOW_LINUX)) == -1) {
      return -1;
    }
  }
  dev = st.st_dev;
  rdev = st.st_rdev;
  memset(b, 0, sizeof(b));
  // STATX_BASIC_STATS, with MTIME and CTIME only when asked for, as Linux
  // answers on the filesystems with fine-grained timestamps (tmpfs, ext4,
  // xfs, btrfs); the fields are filled either way
  Write32(b + 0, 0x73f | (mask & 0xc0));
  Write32(b + 4, st.st_blksize);
  Write32(b + 16, st.st_nlink);
  Write32(b + 20, st.st_uid);
  Write32(b + 24, st.st_gid);
  Write16(b + 28, st.st_mode);
  Write64(b + 32, st.st_ino);
  Write64(b + 40, st.st_size);
  Write64(b + 48, st.st_blocks);
  Write64(b + 64, st.st_atim.tv_sec);
  Write32(b + 72, st.st_atim.tv_nsec);
  Write64(b + 96, st.st_ctim.tv_sec);
  Write32(b + 104, st.st_ctim.tv_nsec);
  Write64(b + 112, st.st_mtim.tv_sec);
  Write32(b + 120, st.st_mtim.tv_nsec);
  // Linux's huge_encode_dev split, as glibc's major() and minor() read it
  Write32(b + 128, ((rdev >> 8) & 0xfff) | ((rdev >> 32) & ~0xfffu));
  Write32(b + 132, (rdev & 0xff) | ((rdev >> 12) & ~0xffu));
  Write32(b + 136, ((dev >> 8) & 0xfff) | ((dev >> 32) & ~0xfffu));
  Write32(b + 140, (dev & 0xff) | ((dev >> 12) & ~0xffu));
  return OsCopyOut(m, bufaddr, b, sizeof(b));
}

static int XlatFchownatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
#ifdef AT_EMPTY_PATH
#ifndef DISABLE_NONPOSIX
  if (x & AT_EMPTY_PATH_LINUX) {
    res |= AT_EMPTY_PATH;
    x &= ~AT_EMPTY_PATH_LINUX;
  }
#endif
#endif
  if (x) {
    LOGF("%s() flags %#x not supported", "fchownat", x);
    return -1;
  }
  return res;
}

static int SysFchown(struct Machine *m, i32 fildes, u32 uid, u32 gid) {
  return VfsFchown(fildes, uid, gid);
}

static int SysFchownat(struct Machine *m, i32 dirfd, i64 pathaddr, u32 uid,
                       u32 gid, i32 flags) {
  const char *path;
  if (!(path = OsString(m, pathaddr))) return -1;
#ifndef DISABLE_NONPOSIX
  if (flags & AT_EMPTY_PATH_LINUX) {
    flags &= AT_EMPTY_PATH_LINUX;
    if (!*path) {
      if (flags) {
        LOGF("%s() flags %d not supported", "fchownat(AT_EMPTY_PATH)", flags);
        return -1;
      }
      return SysFchown(m, dirfd, uid, gid);
    }
  }
#endif
  return VfsChown(GetDirFildes(dirfd), path, uid, gid,
                  XlatFchownatFlags(flags));
}

static int SysChown(struct Machine *m, i64 pathaddr, u32 uid, u32 gid) {
  return SysFchownat(m, AT_FDCWD_LINUX, pathaddr, uid, gid, 0);
}

static int SysLchown(struct Machine *m, i64 pathaddr, u32 uid, u32 gid) {
  return SysFchownat(m, AT_FDCWD_LINUX, pathaddr, uid, gid,
                     AT_SYMLINK_NOFOLLOW_LINUX);
}

#if !defined(DISABLE_OVERLAYS)
static int SysChroot(struct Machine *m, i64 path) {
  return SetOverlays(OsString(m, path), false);
}
#elif !defined(DISABLE_VFS)
static int SysChroot(struct Machine *m, i64 path) {
  return VfsChroot(OsString(m, path));
}
#endif

#ifndef DISABLE_VFS
static int SysMount(struct Machine *m, i64 source, i64 target, i64 fstype,
                    i64 mountflags, i64 data) {
  // No xlat, the VFS system will handle raw Linux options.
  return VfsMount(OsString(m, source), OsString(m, target), OsString(m, fstype),
                  mountflags, (void *)data);
}
#endif

static int SysSync(struct Machine *m) {
#ifdef HAVE_SYNC
  sync();
  return 0;
#else
  // sync() is an xsi extension to posix. not having sync() puts us in a
  // difficult position because the libc wrapper for sync() can't report
  // errors. the best we can do is sync what we know and report an error
  struct Dll *e;
  int *p2, *p = 0;
  size_t i, n = 0;
  LOGF("host platform doesn't support sync()");
  LOCK(&m->system->fds.lock);
  for (e = dll_first(m->system->fds.list); e;
       e = dll_next(m->system->fds.list, e)) {
    if ((p2 = (int *)realloc(p, (n + 1) * sizeof(*p)))) {
      (p = p2)[n++] = FD_CONTAINER(e)->fildes;
    } else {
      break;
    }
  }
  UNLOCK(&m->system->fds.lock);
  for (i = 0; i < n; ++i) {
    VfsFsync(p[i]);
  }
  free(p);
  return enosys();
#endif
}

static int CheckSyncable(int fildes) {
#ifndef __linux
  // FreeBSD doesn't return EINVAL like Linux does when trying to
  // synchronize character devices, e.g. /dev/null. An unresolved
  // question though is if FreeBSD actually does something here.
  struct stat st;
  if (!VfsFstat(fildes, &st) &&  //
      (S_ISCHR(st.st_mode) ||    //
       S_ISFIFO(st.st_mode) ||   //
       S_ISLNK(st.st_mode) ||    //
       S_ISSOCK(st.st_mode))) {
    return einval();
  }
#endif
  return 0;
}

static int SysFsync(struct Machine *m, i32 fildes) {
  if (CheckSyncable(fildes) == -1) return -1;
#ifdef F_FULLSYNC
  int rc;
  // MacOS fsync() provides weaker guarantees than Linux fsync()
  // https://mjtsai.com/blog/2022/02/17/apple-ssd-benchmarks-and-f_fullsync/
  if ((rc = VfsFcntl(fildes, F_FULLFSYNC, 0))) {
    // If the FULLFSYNC failed, fall back to attempting an fsync(). It
    // shouldn't be possible for fullfsync to fail on the local file
    // system (on OSX), so failure indicates that FULLFSYNC isn't
    // supported for this file system. So, attempt an fsync and (for
    // now) ignore the overhead of a superfluous fcntl call. It'd be
    // better to detect fullfsync support once and avoid the fcntl call
    // every time sync is called. ──Quoth SQLite (os_unix.c) It's also
    // possible for F_FULLFSYNC to fail on Cosmopolitan Libc when our
    // binary isn't running on MacOS.
    rc = VfsFsync(fildes);
  }
  return rc;
#else
  return VfsFsync(fildes);
#endif
}

static int SysFdatasync(struct Machine *m, i32 fildes) {
  if (CheckSyncable(fildes) == -1) return -1;
#ifdef F_FULLSYNC
  int rc;
  if ((rc = VfsFcntl(fildes, F_FULLFSYNC, 0))) {
    rc = VfsFsync(fildes);
  }
  return rc;
#elif defined(__APPLE__)
  // fdatasync() on HFS+ doesn't yet flush the file size if it changed
  // correctly so currently we default to the macro that redefines
  // fdatasync() to fsync(). ──Quoth SQLite (os_unix.c)
  return VfsFsync(fildes);
#elif defined(__HAIKU__)
  // Haiku doesn't have fdatasync() yet
  return VfsFsync(fildes);
#else
  return VfsFdatasync(fildes);
#endif
}

static int SysChdir(struct Machine *m, i64 path) {
  return VfsChdir(OsString(m, path));
}

static int SysFchdir(struct Machine *m, i32 fildes) {
  return VfsFchdir(fildes);
}

static int XlatLock(int x) {
  switch (x) {
    case LOCK_UN_LINUX:
      return LOCK_UN;
    case LOCK_SH_LINUX:
      return LOCK_SH;
    case LOCK_SH_LINUX | LOCK_NB_LINUX:
      return LOCK_SH | LOCK_NB;
    case LOCK_EX_LINUX:
      return LOCK_EX;
    case LOCK_EX_LINUX | LOCK_NB_LINUX:
      return LOCK_EX | LOCK_NB;
    default:
      LOGF("bad flock() type: %#x", x);
      return einval();
  }
}

static int SysFlock(struct Machine *m, i32 fd, i32 lock) {
  if ((lock = XlatLock(lock)) == -1) return -1;
  return VfsFlock(fd, lock);
}

static int SysShutdown(struct Machine *m, i32 fd, i32 how) {
  return VfsShutdown(fd, XlatShutdown(how));
}

static int SysListen(struct Machine *m, i32 fd, i32 backlog) {
  return VfsListen(fd, backlog);
}

static int SysMkdirat(struct Machine *m, i32 dirfd, i64 path, i32 mode) {
  return VfsMkdir(GetDirFildes(dirfd), OsString(m, path), mode);
}

static int SysMkdir(struct Machine *m, i64 path, i32 mode) {
  return SysMkdirat(m, AT_FDCWD_LINUX, path, mode);
}

static int SysFchmod(struct Machine *m, i32 fd, u32 mode) {
  return VfsFchmod(fd, mode);
}

static int SysFchmodat(struct Machine *m, i32 dirfd, i64 path, u32 mode) {
  return VfsChmod(GetDirFildes(dirfd), OsString(m, path), mode, 0);
}

static int SysFcntlLock(struct Machine *m, int systemfd, int cmd, i64 arg) {
  int rc;
  int whence;
  int syscmd;
  struct flock flock;
  struct flock_linux flock_linux;
  if (OsCopyIn(m, &flock_linux, arg, sizeof(flock_linux))) {
    return -1;
  }
  if (cmd == F_SETLK_LINUX) {
    syscmd = F_SETLK;
  } else if (cmd == F_SETLKW_LINUX) {
    syscmd = F_SETLKW;
  } else {
    syscmd = F_GETLK;
  }
  memset(&flock, 0, sizeof(flock));
  if (Read16(flock_linux.type) == F_RDLCK_LINUX) {
    flock.l_type = F_RDLCK;
  } else if (Read16(flock_linux.type) == F_WRLCK_LINUX) {
    flock.l_type = F_WRLCK;
  } else if (Read16(flock_linux.type) == F_UNLCK_LINUX) {
    flock.l_type = F_UNLCK;
  } else {
    return einval();
  }
  if ((whence = XlatWhence(Read16(flock_linux.whence))) == -1) return -1;
  flock.l_whence = whence;
  flock.l_start = Read64(flock_linux.start);
  flock.l_len = Read64(flock_linux.len);
  RESTARTABLE(rc = VfsFcntl(systemfd, syscmd, &flock));
  if (rc != -1 && syscmd == F_GETLK) {
    if (flock.l_type == F_RDLCK) {
      Write16(flock_linux.type, F_RDLCK_LINUX);
    } else if (flock.l_type == F_WRLCK) {
      Write16(flock_linux.type, F_WRLCK_LINUX);
    } else {
      Write16(flock_linux.type, F_UNLCK_LINUX);
    }
    if (flock.l_whence == SEEK_END) {
      Write16(flock_linux.whence, SEEK_END_LINUX);
    } else if (flock.l_whence == SEEK_CUR) {
      Write16(flock_linux.whence, SEEK_CUR_LINUX);
    } else {
      Write16(flock_linux.whence, SEEK_SET_LINUX);
    }
    Write64(flock_linux.start, flock.l_start);
    Write64(flock_linux.len, flock.l_len);
    Write32(flock_linux.pid, flock.l_pid);
    OsCopyOut(m, arg, &flock_linux, sizeof(flock_linux));
  }
  return rc;
}

#ifdef HAVE_F_GETOWN_EX
static int UnxlatFownerType(int type) {
  if (type == F_OWNER_TID) return F_OWNER_TID_LINUX;
  if (type == F_OWNER_PID) return F_OWNER_PID_LINUX;
  if (type == F_OWNER_PGRP) return F_OWNER_PGRP_LINUX;
  LOGF("unknown f_owner_ex::type %d", type);
  return einval();
}
#endif

#ifdef F_SETOWN
static int SysFcntlSetownEx(struct Machine *m, i32 fildes, i64 addr) {
  const struct f_owner_ex_linux *gowner;
  if (!(gowner = (const struct f_owner_ex_linux *)OsRead(m, addr,
                                                          sizeof(*gowner)))) {
    return -1;
  }
#ifdef HAVE_F_GETOWN_EX
  struct f_owner_ex howner;
  switch (Read32(gowner->type)) {
    case F_OWNER_TID_LINUX:
      howner.type = F_OWNER_TID;
      howner.pid = (i32)Read32(gowner->pid);
      break;
    case F_OWNER_PID_LINUX:
      howner.type = F_OWNER_PID;
      howner.pid = (i32)Read32(gowner->pid);
      break;
    case F_OWNER_PGRP_LINUX:
      howner.type = F_OWNER_PGRP;
      howner.pid = (i32)Read32(gowner->pid);
      break;
    default:
      LOGF("unknown f_owner_ex::type %" PRId32, Read32(gowner->type));
      return einval();
  }
  return VfsFcntl(fildes, F_SETOWN_EX, &howner);
#else
  pid_t pid;
  switch (Read32(gowner->type)) {
    case F_OWNER_PID_LINUX:
      pid = (i32)Read32(gowner->pid);
      break;
    case F_OWNER_PGRP_LINUX:
      pid = (i32)-Read32(gowner->pid);
      break;
    case F_OWNER_TID_LINUX:
      // POSIX doesn't specify fcntl() as applying per-thread
      if (!(pid = (i32)Read32(gowner->pid)) || pid == m->system->pid) {
        break;
      }
      // fallthrough
    default:
      LOGF("unknown f_owner_ex::type %" PRId32, Read32(gowner->type));
      return einval();
  }
  return VfsFcntl(fildes, F_SETOWN, pid);
#endif
}
#endif

#ifdef F_GETOWN
static int SysFcntlGetownEx(struct Machine *m, i32 fildes, i64 addr) {
  int rc;
  struct f_owner_ex_linux gowner;
  if (!OsValid(m, addr, sizeof(gowner), PROT_WRITE)) return -1;
#ifdef HAVE_F_GETOWN_EX
  int type;
  struct f_owner_ex howner;
  if ((rc = VfsFcntl(fildes, F_GETOWN_EX, &howner)) != -1) {
    if ((type = UnxlatFownerType(howner.type)) != -1) {
      Write32(gowner.type, type);
      Write32(gowner.pid, howner.pid);
      OsCopyOut(m, addr, &gowner, sizeof(gowner));
    } else {
      rc = -1;
    }
  }
#else
  if ((rc = VfsFcntl(fildes, F_GETOWN)) != -1) {
    if (rc >= 0) {
      Write32(gowner.type, F_OWNER_PID_LINUX);
      Write32(gowner.pid, rc);
    } else {
      Write32(gowner.type, F_OWNER_PGRP_LINUX);
      Write32(gowner.pid, -rc);
    }
    OsCopyOut(m, addr, &gowner, sizeof(gowner));
  }
#endif
  return rc;
}
#endif

static int SysFcntl(struct Machine *m, i32 fildes, i32 cmd, i64 arg) {
  int rc, fl;
  struct Fd *fd;
  if (cmd == F_DUPFD_LINUX) {
    return SysDupf(m, fildes, arg, F_DUPFD);
  } else if (cmd == F_DUPFD_CLOEXEC_LINUX) {
    return SysDupf(m, fildes, arg, F_DUPFD_CLOEXEC);
  }
  if (!(fd = GetAndLockFd(m, fildes))) return -1;
  if (cmd == F_GETFD_LINUX) {
    rc = (fd->oflags & O_CLOEXEC) ? FD_CLOEXEC_LINUX : 0;
  } else if (cmd == F_GETFL_LINUX) {
    rc = UnXlatOpenFlags(fd->oflags);
  } else if (cmd == F_SETFD_LINUX) {
    if (!(arg & ~FD_CLOEXEC_LINUX)) {
      if (VfsFcntl(fd->fildes, F_SETFD, arg ? FD_CLOEXEC : 0) != -1) {
        fd->oflags = (fd->oflags & ~O_CLOEXEC) | (arg ? O_CLOEXEC : 0);
        rc = 0;
      } else {
        rc = -1;
      }
    } else {
      rc = einval();
    }
  } else if (cmd == F_SETFL_LINUX) {
    fl = XlatOpenFlags(arg & (O_APPEND_LINUX | O_ASYNC_LINUX | O_DIRECT_LINUX |
                              O_NOATIME_LINUX | O_NDELAY_LINUX));
    if (VfsFcntl(fd->fildes, F_SETFL, fl) != -1) {
      fd->oflags = (fd->oflags & ~SETFL_FLAGS) | fl;
      rc = 0;
    } else {
      rc = -1;
    }
  } else if (cmd == F_SETLK_LINUX ||   //
             cmd == F_SETLKW_LINUX ||  //
             cmd == F_GETLK_LINUX) {
    UnlockFd(fd);
    return SysFcntlLock(m, fildes, cmd, arg);
#ifdef F_SETOWN
  } else if (cmd == F_SETOWN_LINUX) {
    rc = VfsFcntl(fd->fildes, F_SETOWN, arg);
#endif
#ifdef F_GETOWN
  } else if (cmd == F_GETOWN_LINUX) {
    rc = VfsFcntl(fd->fildes, F_GETOWN);
#endif
#ifndef DISABLE_NONPOSIX
#ifdef HAVE_F_GETOWN_EX
  } else if (cmd == F_SETOWN_EX_LINUX) {
    rc = SysFcntlSetownEx(m, fd->fildes, arg);
#endif
#ifdef HAVE_F_GETOWN_EX
  } else if (cmd == F_GETOWN_EX_LINUX) {
    rc = SysFcntlGetownEx(m, fd->fildes, arg);
#endif
#endif
  } else {
    LOGF("missing fcntl() command %" PRId32, cmd);
    rc = einval();
  }
  UnlockFd(fd);
  return rc;
}

static ssize_t SysReadlinkat(struct Machine *m, int dirfd, i64 path,
                             i64 bufaddr, i64 bufsiz) {
  char *buf;
  ssize_t rc;
  const char *s, *exe;
  // This system call raises EINVAL when "bufsiz is not positive."
  // ──Quoth the Linux Programmer's Manual § readlink(2). Some libc
  // implementations (e.g. Musl) consider it to be posixly incorrect.
  if (bufsiz <= 0) return einval();
  if (!(s = OsString(m, path))) return -1;
  if ((exe = GuestExeAlias(m, s)) != s) {  // firebox#J1B
    rc = MIN((i64)strlen(exe), bufsiz);   // truncated, unterminated
    if (OsCopyOut(m, bufaddr, exe, rc) == -1) rc = -1;
    return rc;
  }
  if (!(buf = (char *)AddToFreeList(m, malloc(bufsiz)))) return -1;
  if ((rc = VfsReadlink(GetDirFildes(dirfd), s, buf, bufsiz)) !=
      -1) {
    if (OsCopyOut(m, bufaddr, buf, rc) == -1) rc = -1;
  }
  return rc;
}

static int SysChmod(struct Machine *m, i64 path, u32 mode) {
  return SysFchmodat(m, AT_FDCWD_LINUX, path, mode);
}

static int SysTruncate(struct Machine *m, i64 pathaddr, i64 length) {
  int rc, fd;
  const char *path;
  if (length < 0) return einval();
  if (length > NUMERIC_MAX(off_t)) return eoverflow();
  if (!(path = OsString(m, pathaddr))) return -1;
  RESTARTABLE(fd = VfsOpen(AT_FDCWD, path, O_RDWR | O_CLOEXEC, 0));
  if (fd == -1) return -1;
  FileBeforeWrite(m->system, fd);
  rc = VfsFtruncate(fd, length);
  if (!rc) FileMayHaveShrunk(m->system, fd);
  if (!rc) FileWritten(m->system, fd, -1, length, INT64_MAX);
  VfsClose(fd);
  return rc;
}

static int SysSymlinkat(struct Machine *m, i64 targetpath, i32 newdirfd,
                        i64 linkpath) {
  return VfsSymlink(OsString(m, targetpath), GetDirFildes(newdirfd),
                    OsString(m, linkpath));
}

static int SysSymlink(struct Machine *m, i64 targetpath, i64 linkpath) {
  return SysSymlinkat(m, targetpath, AT_FDCWD_LINUX, linkpath);
}

static int SysReadlink(struct Machine *m, i64 path, i64 bufaddr, u64 size) {
  return SysReadlinkat(m, AT_FDCWD_LINUX, path, bufaddr, size);
}

static int SysMknodat(struct Machine *m, i32 dirfd, i64 path, i32 mode,
                      u64 dev) {
  _Static_assert(S_IFIFO == 0010000, "");   // pipe
  _Static_assert(S_IFCHR == 0020000, "");   // character device
  _Static_assert(S_IFDIR == 0040000, "");   // directory
  _Static_assert(S_IFBLK == 0060000, "");   // block device
  _Static_assert(S_IFREG == 0100000, "");   // regular file
  _Static_assert(S_IFLNK == 0120000, "");   // symbolic link
  _Static_assert(S_IFSOCK == 0140000, "");  // socket
  _Static_assert(S_IFMT == 0170000, "");    // mask of file types above
  if ((mode & S_IFMT) == S_IFIFO) {
    return VfsMkfifo(GetDirFildes(dirfd), OsString(m, path), mode & ~S_IFMT);
  } else {
    LOGF("mknod mode %#o not supported yet", mode);
    return enosys();
  }
}

static int SysMknod(struct Machine *m, i64 path, i32 mode, u64 dev) {
  return SysMknodat(m, AT_FDCWD_LINUX, path, mode, dev);
}

static int XlatPrio(int x) {
  switch (x) {
    XLAT(0, PRIO_PROCESS);
    XLAT(1, PRIO_PGRP);
    XLAT(2, PRIO_USER);
    default:
      return -1;
  }
}

static int SysGetpriority(struct Machine *m, i32 which, u32 who) {
  int rc;
  errno = 0;
  rc = getpriority(XlatPrio(which), who);
  if (rc == -1 && errno) return -1;
  return MAX(-20, MIN(19, rc)) + 20;
}

static int SysSetpriority(struct Machine *m, i32 which, u32 who, int prio) {
  return setpriority(XlatPrio(which), who, prio);
}

static int XlatUnlinkatFlags(int x) {
  int res = 0;
  if (x & AT_REMOVEDIR_LINUX) {
    res |= AT_REMOVEDIR;
    x &= ~AT_REMOVEDIR_LINUX;
  }
  if (x) {
    LOGF("%s() flags %#x not supported", "unlinkat", x);
    return einval();
  }
  return res;
}

static int SysUnlinkat(struct Machine *m, i32 dirfd, i64 pathaddr, i32 flags) {
  int rc;
  const char *path;
  dirfd = GetDirFildes(dirfd);
  if ((flags = XlatUnlinkatFlags(flags)) == -1) return -1;
  if (!(path = OsString(m, pathaddr))) return -1;
  rc = VfsUnlink(dirfd, path, flags);
#ifndef __linux
  // POSIX.1 says unlink(directory) raises EPERM but on Linux
  // it always raises EISDIR, which is so much less ambiguous
  if (rc == -1 && !flags && errno == EPERM) {
    struct stat st;
    if (!fstatat(dirfd, path, &st, 0) && S_ISDIR(st.st_mode)) {
      errno = EISDIR;
    } else {
      errno = EPERM;
    }
  }
#endif
  return rc;
}

static int SysUnlink(struct Machine *m, i64 pathaddr) {
  return SysUnlinkat(m, AT_FDCWD_LINUX, pathaddr, 0);
}

static int SysRmdir(struct Machine *m, i64 path) {
  return SysUnlinkat(m, AT_FDCWD_LINUX, path, AT_REMOVEDIR_LINUX);
}

static int SysRenameat2(struct Machine *m, int srcdirfd, i64 srcpath,
                        int dstdirfd, i64 dstpathaddr, i32 flags) {
  struct stat st;
  i32 unsupported;
  const char *dstpath;
  i32 supported = RENAME_NOREPLACE_LINUX;
  if ((unsupported = flags & ~supported)) {
    LOGF("%s flags not supported yet: %#" PRIx32, "renameat2", unsupported);
    return einval();
  }
  if (!(dstpath = OsString(m, dstpathaddr))) return -1;
  // TODO: check for renameat2 in configure script
  if ((flags & RENAME_NOREPLACE_LINUX) &&
      !VfsStat(GetDirFildes(dstdirfd), dstpath, &st, AT_SYMLINK_NOFOLLOW)) {
    errno = EEXIST;
    return -1;
  }
  return VfsRename(GetDirFildes(srcdirfd), OsString(m, srcpath),
                   GetDirFildes(dstdirfd), dstpath);
}

static int SysRenameat(struct Machine *m, int srcdirfd, i64 srcpath,
                       int dstdirfd, i64 dstpath) {
  return SysRenameat2(m, srcdirfd, srcpath, dstdirfd, dstpath, 0);
}

static int SysRename(struct Machine *m, i64 src, i64 dst) {
  return SysRenameat(m, AT_FDCWD_LINUX, src, AT_FDCWD_LINUX, dst);
}

// linkat takes AT_SYMLINK_FOLLOW and AT_EMPTY_PATH and nothing else; Linux
// refuses any other bit with EINVAL (firebox#QSB: AT_EMPTY_PATH, how a program
// names an O_TMPFILE, was dropped and the -1 passed on as the host's flags)
static int XlatLinkatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    res |= AT_SYMLINK_FOLLOW;
    x &= ~AT_SYMLINK_FOLLOW_LINUX;
  }
  if (x & AT_EMPTY_PATH_LINUX) {
#ifdef AT_EMPTY_PATH
    res |= AT_EMPTY_PATH;
    x &= ~AT_EMPTY_PATH_LINUX;
#else
    return enoent();  // as a kernel that knows no AT_EMPTY_PATH reads ""
#endif
  }
  if (x) return einval();
  return res;
}

static i32 SysLinkat(struct Machine *m,  //
                     i32 olddirfd,       //
                     i64 oldpath,        //
                     i32 newdirfd,       //
                     i64 newpath,        //
                     i32 flags) {
  int hostflags;
  if ((hostflags = XlatLinkatFlags(flags)) == -1) return -1;
  return VfsLink(GetDirFildes(olddirfd), OsString(m, oldpath),
                 GetDirFildes(newdirfd), OsString(m, newpath), hostflags);
}

static int SysLink(struct Machine *m, i64 existingpath, i64 newpath) {
  return SysLinkat(m, AT_FDCWD_LINUX, existingpath, AT_FDCWD_LINUX, newpath, 0);
}

static bool IsBlinkSig(struct System *s, int sig) {
  unassert(1 <= sig && sig <= 64);
  return !!(s->blinksigs & ((u64)1 << (sig - 1)));
}

static void ResetTimerDispositions(struct System *s) {
  struct itimerval it;
  memset(&it, 0, sizeof(it));
  setitimer(ITIMER_REAL, &it, 0);
}

static void ResetSignalDispositions(struct System *s) {
  int sig;
  int syssig;
  LOCK(&s->sig_lock);
  for (sig = 1; sig <= 64; ++sig) {
    if (!IsBlinkSig(s, sig) &&
        s->hands[sig - 1].handler != SIG_IGN_LINUX &&
        s->hands[sig - 1].handler != SIG_DFL_LINUX &&
        (syssig = XlatSignal(sig)) != -1) {
      s->hands[sig - 1].handler = SIG_DFL_LINUX;
      SyncHostSignal(s, sig);
    }
  }
  UNLOCK(&s->sig_lock);
}

// firebox#1DB: an exec whose program is reached through a descriptor
// (/proc/self/fd/N, /dev/fd/N, execveat). Linux opens the program before it
// closes the close-on-exec descriptors, so fexecve and bubblewrap's exec of a
// close-on-exec N run; Blink loaded the path after closing N and failed with
// ENOENT. The callers below open the program first and hand that descriptor
// to the loader (SetExecFile); the new program does not inherit it.

// the guest descriptor a path names through Linux's magic links, or -1
static int GuestFdOfPath(const char *p) {
  int n;
  size_t k;
  char self[32];
  if (!strncmp(p, "/dev/fd/", 8)) {
    p += 8;
  } else if (!strncmp(p, "/proc/self/fd/", 14)) {
    p += 14;
  } else if (!strncmp(p, "/proc/thread-self/fd/", 21)) {
    p += 21;
  } else {
    snprintf(self, sizeof(self), "/proc/%d/fd/", (int)getpid());
    if (strncmp(p, self, (k = strlen(self)))) return -1;
    p += k;
  }
  if (!*p) return -1;
  for (n = 0; *p; ++p) {
    if (*p < '0' || *p > '9' || n > 99999999) return -1;
    n = n * 10 + (*p - '0');
  }
  return n;
}

// a readable descriptor for the file host descriptor fd refers to: fd itself
// when that can be read, else a reopen through /proc (an O_PATH or write-only
// descriptor), which is how Linux's exec opens it. Closes fd if it isn't that.
static int ReopenForExec(int fd) {
  int rc, err;
  struct stat st;
  char c, path[32];
  // nothing else can be run, and opening a FIFO would wait for its other end
  if (VfsFstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
    VfsClose(fd);
    return eacces();
  }
  if (VfsPread(fd, &c, 1, 0) != -1) return fd;
  snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
  rc = VfsOpen(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
  err = errno;
  VfsClose(fd);
  errno = err;
  return rc;
}

// the path /proc/self/exe names for a program opened as host descriptor fd
static char *ExeOfHostFd(int fd) {
  char path[32], *exe;
  snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
  if ((exe = realpath(path, 0)) && !strncmp(exe, "/proc/", 6)) {
    free(exe);
    exe = 0;
  }
  return exe;
}

// opens the program guest descriptor gfd refers to; *cloexec says whether gfd
// closes on exec. -1 with EBADF if gfd is not open.
static int OpenGuestFdForExec(struct Machine *m, int gfd, bool *cloexec) {
  int rc;
  struct Fd *f;
  if (!(f = GetAndLockFd(m, gfd))) return -1;
  *cloexec = !!(f->oflags & O_CLOEXEC);
  rc = VfsFcntl(f->fildes, F_DUPFD_CLOEXEC, 0);
  UnlockFd(f);
  return rc == -1 ? -1 : ReopenForExec(rc);
}

// returns -1 with errno if the exec is refused; returns 0 if Blink cannot
// emulate the program (the caller asks the host); else does not return
static int ExecveBlink(struct Machine *m, char *prog, char **argv,
                       char **envp, bool inaccessible) {
  char *execfn;
  sigset_t block;
  if (m->system->exec) {
    // it's worth blocking signals on the outside of the if statement
    // since open() during the executable check, might possibly EINTR
    // and the same could apply to calling close() on our cloexec fds
    execfn = prog;
    sigfillset(&block);
    unassert(!pthread_sigmask(SIG_BLOCK, &block, &m->system->exec_sigmask));
    if (CanEmulateExecutable(m, &prog, &argv)) {
      if (inaccessible && prog != execfn) {
        // a script reached through a close-on-exec descriptor: the path its
        // interpreter would be given is closed by then, so Linux refuses
        unassert(!pthread_sigmask(SIG_SETMASK, &m->system->exec_sigmask, 0));
        return enoent();
      }
      // point of no return
      // prog/argv/envp are copied onto the freelist
      m->sysdepth = 0;
      CollectPageLocks(m);
      // TODO(jart): Prevent possibility of stack overflow.
      SYS_LOGF("m->system->exec(%s)", prog);
      SysCloseExec(m->system);
      ResetTimerDispositions(m->system);
      ResetSignalDispositions(m->system);
      _Exit(m->system->exec(execfn, prog, argv, envp));
    }
    unassert(!pthread_sigmask(SIG_SETMASK, &m->system->exec_sigmask, 0));
  }
  return 0;
}

// progfd: the program, already opened (firebox#1DB), or -1 to open prog
static int Execve(struct Machine *m, char *prog, char **argv, char **envp,
                  int progfd, bool inaccessible) {
  int rc, err;
  LOCK(&m->system->exec_lock);
  if (progfd != -1) SetExecFile(progfd, ExeOfHostFd(progfd));
  rc = ExecveBlink(m, prog, argv, envp, inaccessible);
  err = errno;
  SetExecFile(-1, 0);
  errno = err;
  if (rc != -1) {
    SYS_LOGF("execve(%s)", prog);
    VfsExecve(prog, argv, envp);
  }
  UNLOCK(&m->system->exec_lock);
  return -1;
}

static int SysExecve(struct Machine *m, i64 pa, i64 aa, i64 ea) {
  int gfd, progfd;
  bool cloexec = false;
  const char *exe;
  char *prog, **argv, **envp;
  if (!(prog = CopyStr(m, pa))) return -1;
  if ((exe = GuestExeAlias(m, prog)) != prog &&  // firebox#J1B
      !(prog = (char *)AddToFreeList(m, strdup(exe)))) {
    return -1;
  }
  if (!(argv = CopyStrList(m, aa))) return -1;
  if (!(envp = CopyStrList(m, ea))) return -1;
  progfd = -1;
  if ((gfd = GuestFdOfPath(prog)) != -1 &&
      (progfd = OpenGuestFdForExec(m, gfd, &cloexec)) == -1) {
    return errno == EBADF ? enoent() : -1;  // the link does not exist
  }
  return Execve(m, prog, argv, envp, progfd, cloexec);
}

// the name Linux gives a program execveat reaches through dirfd
static char *ExecFdName(int dirfd, const char *path) {
  char *s;
  size_t n = 32 + (path ? strlen(path) : 0);
  if ((s = (char *)malloc(n))) {
    if (path) {
      snprintf(s, n, "/dev/fd/%d/%s", dirfd, path);
    } else {
      snprintf(s, n, "/dev/fd/%d", dirfd);
    }
  }
  return s;
}

static int SysExecveat(struct Machine *m, i32 dirfd, i64 pa, i64 aa, i64 ea,
                       i32 flags) {
  int progfd;
  struct Fd *f;
  bool cloexec = false;
  char *prog, **argv, **envp, *fn;
  if (flags & ~(AT_EMPTY_PATH_LINUX | AT_SYMLINK_NOFOLLOW_LINUX)) {
    return einval();
  }
  if (!(prog = CopyStr(m, pa))) return -1;
  if (!(argv = CopyStrList(m, aa))) return -1;
  if (!(envp = CopyStrList(m, ea))) return -1;
  if (!*prog) {
    if (!(flags & AT_EMPTY_PATH_LINUX)) return enoent();
    if (dirfd == AT_FDCWD_LINUX) return eacces();  // a directory
    if ((progfd = OpenGuestFdForExec(m, dirfd, &cloexec)) == -1) return -1;
    if (!(fn = ExecFdName(dirfd, 0)) ||
        !(prog = (char *)AddToFreeList(m, fn))) {
      VfsClose(progfd);
      return enomem();
    }
    return Execve(m, prog, argv, envp, progfd, cloexec);
  }
  if ((*prog == '/' || dirfd == AT_FDCWD_LINUX) &&
      !(flags & AT_SYMLINK_NOFOLLOW_LINUX)) {
    return SysExecve(m, pa, aa, ea);
  }
  if ((progfd = VfsOpen(GetDirFildes(dirfd), prog,
                        O_RDONLY | O_CLOEXEC |
                            (flags & AT_SYMLINK_NOFOLLOW_LINUX ? O_NOFOLLOW
                                                               : 0),
                        0)) == -1) {
    return -1;
  }
  if (*prog != '/' && dirfd != AT_FDCWD_LINUX) {
    // Linux names it /dev/fd/N/path, which a script's interpreter can open
    // only while N stays open
    if ((f = GetAndLockFd(m, dirfd))) {
      cloexec = !!(f->oflags & O_CLOEXEC);
      UnlockFd(f);
    }
    if (!(fn = ExecFdName(dirfd, prog)) ||
        !(prog = (char *)AddToFreeList(m, fn))) {
      VfsClose(progfd);
      return enomem();
    }
  }
  return Execve(m, prog, argv, envp, progfd, cloexec);
}

static int SysWait4(struct Machine *m, int pid, i64 opt_out_wstatus_addr,
                    int options, i64 opt_out_rusage_addr) {
  int rc;
  int wstatus;
  i32 gwstatus;
  u8 gwstatusb[4];
  struct rusage hrusage;
  struct rusage_linux grusage;
  if ((options = XlatWait(options)) == -1) return -1;
  if ((opt_out_wstatus_addr && !OsValid(m, opt_out_wstatus_addr,
                                              sizeof(gwstatusb), PROT_WRITE)) ||
      (opt_out_rusage_addr &&
       !OsValid(m, opt_out_rusage_addr, sizeof(grusage), PROT_WRITE))) {
    return -1;
  }
#ifdef HAVE_WAIT4
  RESTARTABLE(rc = wait4(pid, &wstatus, options, &hrusage));
#else
  memset(&hrusage, 0, sizeof(hrusage));
  if (opt_out_rusage_addr && (!pid || pid == -1)) {
    LOGF("wait4(rusage) with indeterminate pid not possible on this platform");
  } else {
    getrusage(pid < 0 ? -pid : pid, &hrusage);
  }
  RESTARTABLE(rc = waitpid(pid, &wstatus, options));
#endif
  if (rc != -1 && rc != 0) {
    if (opt_out_wstatus_addr) {
#ifdef WIFCONTINUED
      if (WIFCONTINUED(wstatus)) {
        gwstatus = 0xffff;
        SYS_LOGF("pid %d continued", rc);
      } else
#endif
          if (WIFEXITED(wstatus)) {
        int exitcode;
        exitcode = WEXITSTATUS(wstatus) & 255;
        gwstatus = exitcode << 8;
        SYS_LOGF("pid %d exited %d", rc, exitcode);
      } else if (WIFSTOPPED(wstatus)) {
        int stopsig;
        stopsig = UnXlatSignal(WSTOPSIG(wstatus));
        gwstatus = stopsig << 8 | 127;
        SYS_LOGF("pid %d stopped %s", rc, DescribeSignal(stopsig));
      } else {
        int termsig;
        unassert(WIFSIGNALED(wstatus));
        termsig = UnXlatSignal(WTERMSIG(wstatus));
        SYS_LOGF("pid %d terminated %s", rc, DescribeSignal(termsig));
        gwstatus = termsig & 127;
      }
      Write32(gwstatusb, gwstatus);
      OsCopyOut(m, opt_out_wstatus_addr, gwstatusb, sizeof(gwstatusb));
    }
    if (opt_out_rusage_addr) {
      XlatRusageToLinux(&grusage, &hrusage);
      OsCopyOut(m, opt_out_rusage_addr, &grusage, sizeof(grusage));
    }
  }
  return rc;
}

static int SysGetrusage(struct Machine *m, i32 resource, i64 rusageaddr) {
  int rc;
  struct rusage hrusage;
  struct rusage_linux grusage;
  if ((rc = getrusage(XlatRusage(resource), &hrusage)) != -1) {
    XlatRusageToLinux(&grusage, &hrusage);
    if (OsCopyOut(m, rusageaddr, &grusage, sizeof(grusage)) == -1) {
      rc = -1;
    }
  }
  return rc;
}

static bool IsSupportedResourceLimit(int resource) {
  return resource == RLIMIT_AS_LINUX ||    //
         resource == RLIMIT_DATA_LINUX ||  //
         resource == RLIMIT_NOFILE_LINUX;
}

static void GetResourceLimit_(struct Machine *m, int resource,
                              struct rlimit_linux *lux) {
  LOCK(&m->system->mmap_lock);
  memcpy(lux, m->system->rlim + resource, sizeof(*lux));
  UNLOCK(&m->system->mmap_lock);
}

// The host has to hand out as many descriptors as the program may have. A lower
// limit is kept by Blink alone, which needs some numbers for itself.
static void RaiseHostFdLimit(u64 lim) {
  struct rlimit rl;
  if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur < lim) {
    rl.rlim_cur = MIN(lim, rl.rlim_max);
    setrlimit(RLIMIT_NOFILE, &rl);
  }
}

static int SetResourceLimit(struct Machine *m, int resource,
                            const struct rlimit_linux *lux) {
  int rc;
  LOCK(&m->system->mmap_lock);
  if (Read64(lux->cur) <= Read64(m->system->rlim[resource].max) &&
      Read64(lux->max) <= Read64(m->system->rlim[resource].max)) {
    memcpy(m->system->rlim + resource, lux, sizeof(*lux));
    if (resource == RLIMIT_NOFILE_LINUX) RaiseHostFdLimit(Read64(lux->cur));
    rc = 0;
  } else {
    rc = eperm();
  }
  UNLOCK(&m->system->mmap_lock);
  return rc;
}

static int SysGetrlimit(struct Machine *m, i32 resource, i64 rlimitaddr) {
  int rc;
  struct rlimit rlim;
  struct rlimit_linux lux;
  if (IsSupportedResourceLimit(resource)) {
    GetResourceLimit_(m, resource, &lux);
    return OsCopyOut(m, rlimitaddr, &lux, sizeof(lux));
  }
  if ((rc = getrlimit(XlatResource(resource), &rlim)) != -1) {
    XlatRlimitToLinux(&lux, &rlim);
    if (OsCopyOut(m, rlimitaddr, &lux, sizeof(lux)) == -1) rc = -1;
  }
  return rc;
}

static int SysSetrlimit(struct Machine *m, i32 resource, i64 rlimitaddr) {
  int sysresource;
  struct rlimit rlim;
  const struct rlimit_linux *lux;
  if (!(lux = (const struct rlimit_linux *)OsRead(m, rlimitaddr,
                                                   sizeof(*lux)))) {
    return -1;
  }
  if (IsSupportedResourceLimit(resource)) {
    return SetResourceLimit(m, resource, lux);
  }
  if ((sysresource = XlatResource(resource)) == -1) return -1;
  XlatLinuxToRlimit(sysresource, &rlim, lux);
  return setrlimit(sysresource, &rlim);
}

static int SysPrlimit(struct Machine *m, i32 pid, i32 resource,
                      i64 new_rlimit_addr, i64 old_rlimit_addr) {
  if (pid && pid != m->system->pid) {
    return eperm();
  }
#ifndef TINY
  if ((old_rlimit_addr &&
       !OsValid(m, old_rlimit_addr, sizeof(struct rlimit_linux),
                      PROT_WRITE)) &&
      (new_rlimit_addr &&
       !OsValid(m, new_rlimit_addr, sizeof(struct rlimit_linux),
                      PROT_READ))) {
    return -1;
  }
#endif
  if ((old_rlimit_addr && SysGetrlimit(m, resource, old_rlimit_addr) == -1) ||
      (new_rlimit_addr && SysSetrlimit(m, resource, new_rlimit_addr) == -1)) {
    return -1;
  }
  return 0;
}

static int SysSysinfo(struct Machine *m, i64 siaddr) {
  struct sysinfo_linux si;
  if (sysinfo_linux(&si) == -1) return -1;
  OsCopyOut(m, siaddr, &si, sizeof(si));
  return 0;
}

static i64 SysGetcwd(struct Machine *m, i64 bufaddr, i64 size) {
  i64 res;
  size_t n;
  char buf[PATH_MAX + 1];
  if (size < 0) return enomem();
  if (VfsGetcwd(buf, sizeof(buf))) {
    n = strlen(buf) + 1;
    if (size < n) {
      res = erange();
    } else if (OsCopyOut(m, bufaddr, buf, n) != -1) {
      res = n;
    } else {
      res = -1;
    }
  } else {
    res = -1;
  }
  return res;
}

static ssize_t SysGetrandom(struct Machine *m, i64 a, size_t n, int f) {
  char *p;
  ssize_t rc;
  int besteffort, unsupported;
  besteffort = GRND_NONBLOCK_LINUX | GRND_RANDOM_LINUX | GRND_INSECURE_LINUX;
  if ((unsupported = f & ~besteffort)) {
    LOGF("%s() flags %d not supported", "getrandom", unsupported);
    return einval();
  }
  // firebox#BLK: GRND_INSECURE (Linux 5.6) never blocks and never fails for
  // want of entropy; the host's pool is initialized long before a guest runs,
  // so a plain non-blocking read is what it asks for. It cannot be combined
  // with GRND_RANDOM.
  if (f & GRND_INSECURE_LINUX) {
    if (f & GRND_RANDOM_LINUX) return einval();
    f = (f & ~GRND_INSECURE_LINUX) | GRND_NONBLOCK_LINUX;
  }
  if (n) {
    if (!(p = (char *)AddToFreeList(m, malloc(n)))) return -1;
    RESTARTABLE(rc = GetRandom(p, n, f));
    if (rc != -1) {
      if (OsCopyOut(m, a, p, rc) == -1) {
        rc = -1;
      }
    }
  } else {
    rc = 0;
  }
  return rc;
}

void OnSignal(int sig, siginfo_t *si, void *uc) {
  struct SigInfo info = {.code = SI_KERNEL_LINUX};
  int gsig = UnXlatSignal(sig);
  SIG_LOGF("OnSignal(%s)", DescribeSignal(gsig));
  // the guest is told what the host saw (firebox#QBB)
  if (si) {
    info.code = UnXlatSiCode(gsig, si->si_code);
    info.pid = si->si_pid;
    info.uid = si->si_uid;
    if (sig == SIGCHLD) {
      info.value = (u32)(info.code == CLD_EXITED_LINUX
                             ? si->si_status
                             : UnXlatSignal(si->si_status));
    } else if (info.code == SI_QUEUE_LINUX) {
      info.value = (uintptr_t)si->si_value.sival_ptr;
    }
  }
  // firebox#MQ8: a host signal is process-directed; it goes to a guest thread
  // that does not block it, not simply to the one the host interrupted
  EnqueueProcessSignal(g_machine, gsig, &info);
}

// Gives the host the disposition that makes the guest's come true. The guest
// handler, SIG_DFL and SIG_IGN carry over, except that a SIG_DFL signal some
// signalfd watches goes to Blink's handler: on Linux it waits in the pending
// set for the signalfd, where the host default would act on it (firebox#7KG).
// The caller holds sig_lock.
// firebox#PME: a signal a guest thread blocks stays pending until it is
// unblocked or waited for, whatever its disposition; Linux neither kills for
// a blocked SIGTERM nor drops a blocked SIGCHLD. While the guest's handler is
// SIG_DFL the host's was SIG_DFL too, so a blocked SIGUSR1 from another
// process killed Blink, and a blocked SIGCHLD vanished before sigwaitinfo
// could take it. Once a thread blocks such a signal, the host hands it to
// Blink, which queues it and applies the default action itself when it is
// delivered (TerminateSignal re-raises it with the host's default). The stop
// signals keep the host's default: Blink cannot stop a process itself.
static void CatchBlockedDefaults(struct Machine *m, u64 set) {
  int sig;
  u64 want;
  struct System *s = m->system;
  set &= ~(((u64)1 << (SIGKILL_LINUX - 1)) | ((u64)1 << (SIGSTOP_LINUX - 1)) |
           ((u64)1 << (SIGTSTP_LINUX - 1)) | ((u64)1 << (SIGTTIN_LINUX - 1)) |
           ((u64)1 << (SIGTTOU_LINUX - 1)));
  if (!(set & ~s->dflcaught)) return;
  LOCK(&s->sig_lock);
  want = set & ~s->dflcaught;
  s->dflcaught |= want;
  for (sig = 1; sig <= 64; ++sig) {
    if ((want & ((u64)1 << (sig - 1))) &&
        s->hands[sig - 1].handler == SIG_DFL_LINUX) {
      SyncHostSignal(s, sig);
    }
  }
  UNLOCK(&s->sig_lock);
}

void SyncHostSignal(struct System *s, int sig) {
  int syssig;
  u64 flags;
  i64 handler;
  struct sigaction syshand;
  if (IsBlinkSig(s, sig) || (syssig = XlatSignal(sig)) == -1) return;
  handler = s->hands[sig - 1].handler;
  flags = s->hands[sig - 1].flags;
  if (handler == SIG_IGN_LINUX) flags &= ~SA_NOCLDWAIT_LINUX;
  memset(&syshand, 0, sizeof(syshand));
  sigfillset(&syshand.sa_mask);
  syshand.sa_flags = SA_SIGINFO;
  if (flags & SA_NOCLDSTOP_LINUX) syshand.sa_flags |= SA_NOCLDSTOP;
#ifdef SA_NOCLDWAIT
  if (flags & SA_NOCLDWAIT_LINUX) syshand.sa_flags |= SA_NOCLDWAIT;
#endif
  if (handler == SIG_IGN_LINUX) {
    syshand.sa_handler = SIG_IGN;
  } else if (handler == SIG_DFL_LINUX && !IsSignalWatchedBySignalfd(sig) &&
             !(s->dflcaught & ((u64)1 << (sig - 1)))) {
    syshand.sa_handler = SIG_DFL;
  } else {
    syshand.sa_sigaction = OnSignal;
  }
  if (sigaction(syssig, &syshand, 0)) {
    LOGF("system sigaction(%s) returned %s", DescribeSignal(sig),
         DescribeHostErrno(errno));
  }
}

static int SysSigaction(struct Machine *m, int sig, i64 act, i64 old,
                        u64 sigsetsize) {
  u64 flags = 0;
  i64 handler = 0;
  bool isignored = false;
  struct OsAction hand;
  u32 supported = SA_SIGINFO_LINUX |    //
                  SA_RESTART_LINUX |    //
                  SA_ONSTACK_LINUX |    //
                  SA_NODEFER_LINUX |    //
                  m->system->abi->action_flags |  //
                  SA_RESETHAND_LINUX |  //
#ifdef SA_NOCLDWAIT
                  SA_NOCLDWAIT_LINUX |  //
#endif
                  SA_NOCLDSTOP_LINUX;
  if (sigsetsize != 8) return einval();
  if (!(1 <= sig && sig <= 64)) return einval();
  if (sig == SIGKILL_LINUX || sig == SIGSTOP_LINUX) return einval();
  if (old && !OsValid(m, old, m->system->abi->action_size, PROT_WRITE)) {
    return -1;
  }
  memset(&hand, 0, sizeof(hand));
  if (act) {
    if (m->system->abi->get_action(m, act, &hand) == -1) return -1;
    flags = hand.flags;
    handler = hand.handler;
    if (handler == SIG_IGN_LINUX) {
      flags &= ~SA_NOCLDWAIT_LINUX;
    }
    if (flags & ~supported) {
      LOGF("unrecognized sigaction() flags: %#" PRIx64, flags & ~supported);
      return einval();
    }
    switch (handler) {
      case SIG_DFL_LINUX:
        isignored = IsSignalIgnoredByDefault(sig);
        break;
      case SIG_IGN_LINUX:
        isignored = true;
        break;
      default:
        if (m->system->abi->validate_handler(m, &hand) == -1) return -1;
        break;
    }
  }
  LOCK(&m->system->sig_lock);
  if (old) {
    m->system->abi->put_action(m, old, &m->system->hands[sig - 1]);
  }
  if (act) {
    m->system->hands[sig - 1] = hand;
    if (isignored) {
      // Linux discards the pending copies of every thread and of the process
      // (firebox#NA6: only the caller's were dropped)
      DropPendingSignal(m->system, sig);
    }
    SyncHostSignal(m->system, sig);
  }
  UNLOCK(&m->system->sig_lock);
  return 0;
}

static int SysGetitimer(struct Machine *m, int which, i64 curvaladdr) {
  int rc;
  struct itimerval it;
  struct itimerval_linux git;
  if ((rc = getitimer(UnXlatItimer(which), &it)) != -1) {
    XlatItimervalToLinux(&git, &it);
    OsCopyOut(m, curvaladdr, &git, sizeof(git));
  }
  return rc;
}

static int SysSetitimer(struct Machine *m, int which, i64 neuaddr,
                        i64 oldaddr) {
  int rc;
  struct itimerval_linux gold;
  struct itimerval neu, *neup, old;
  const struct itimerval_linux *git = 0;
  if ((neuaddr && !(git = (const struct itimerval_linux *)OsRead(
                        m, neuaddr, sizeof(*git)))) ||
      (oldaddr && !OsValid(m, oldaddr, sizeof(gold), PROT_WRITE))) {
    return -1;
  }
  if (git) {
    XlatLinuxToItimerval(&neu, git);
    neup = &neu;
  } else {
    neup = 0;
  }
  if ((rc = setitimer(UnXlatItimer(which), neup, &old)) != -1) {
    if (oldaddr) {
      XlatItimervalToLinux(&gold, &old);
      OsCopyOut(m, oldaddr, &gold, sizeof(gold));
    }
  }
  return rc;
}

static int SysNanosleep(struct Machine *m, i64 req, i64 rem) {
  struct timespec_linux gt;
  const struct timespec_linux *gtp;
  struct timespec ts, now, deadline;
  now = GetTime();
  if ((rem && !OsValid(m, rem, sizeof(gtp), PROT_WRITE)) ||
      !(gtp = (const struct timespec_linux *)OsRead(m, req, sizeof(*gtp)))) {
    return -1;
  }
  ts.tv_sec = Read64(gtp->sec);
  ts.tv_nsec = Read64(gtp->nsec);
  if (ts.tv_sec < 0) return einval();
  if (!(0 <= ts.tv_nsec && ts.tv_nsec < 1000000000)) return einval();
  deadline = AddTime(now, ts);
  for (;;) {
    if (CompareTime(now, deadline) >= 0) return 0;
    ts = SubtractTime(deadline, now);
    if (nanosleep(&ts, 0)) {
      unassert(errno == EINTR);
      // this may run a guest signal handler before returning
      if (CheckInterrupt(m, false)) {
        // a signal was delivered or is about to be delivered
        if (rem) {
          // rem is only updated when -1 w/ eintr is returned
          now = GetTime();
          if (CompareTime(now, deadline) < 0) {
            ts = SubtractTime(deadline, now);
          } else {
            ts = GetZeroTime();
          }
          Write64(gt.sec, ts.tv_sec);
          Write64(gt.nsec, ts.tv_nsec);
          OsCopyOut(m, rem, &gt, sizeof(gt));
        }
        return -1;
      }
    }
    // sleep apis aren't nearly as fast and reliable as time apis
    // even if nanosleep() claims it slept the full time we check
    now = GetTime();
  }
}

static int SysClockNanosleep(struct Machine *m, int clock, int flags,
                             i64 reqaddr, i64 remaddr) {
  int rc;
  clock_t sysclock;
  struct timespec req, rem;
  struct timespec_linux gtimespec;
  if (XlatClock(clock, &sysclock) == -1) return -1;
  // Linux sleeps on a clock only where the clock has an nsleep method,
  // whatever the host's clock_nanosleep would make of it (firebox#BLK): the
  // coarse, raw and thread-CPU clocks have none, and the alarm clocks need
  // CAP_WAKE_ALARM, which a guest does not hold.
  switch (clock) {
    case CLOCK_THREAD_CPUTIME_ID_LINUX:
    case CLOCK_MONOTONIC_RAW_LINUX:
    case CLOCK_REALTIME_COARSE_LINUX:
    case CLOCK_MONOTONIC_COARSE_LINUX:
      return eopnotsupp();
    case CLOCK_REALTIME_ALARM_LINUX:
    case CLOCK_BOOTTIME_ALARM_LINUX:
      return eperm();
    default:
      break;
  }
  flags &= TIMER_ABSTIME_LINUX;  // Linux ignores the other bits
  if (OsCopyIn(m, &gtimespec, reqaddr, sizeof(gtimespec)) == -1) {
    return -1;
  }
  req.tv_sec = Read64(gtimespec.sec);
  req.tv_nsec = Read64(gtimespec.nsec);
TryAgain:
#if defined(TIMER_ABSTIME) && !defined(__OpenBSD__)
  flags = flags & TIMER_ABSTIME_LINUX ? TIMER_ABSTIME : 0;
  if ((rc = clock_nanosleep(sysclock, flags, &req, &rem)) == EINVAL &&
      sysclock != CLOCK_MONOTONIC) {
    // a host that reads a clock but cannot sleep on it (wasix: BOOTTIME):
    // sleep on CLOCK_MONOTONIC for the time left on the guest's clock
    // (firebox#BLK), which is what Linux's nsleep on that clock waits for
    struct timespec now, left;
    if (!flags) {
      rc = clock_nanosleep(CLOCK_MONOTONIC, 0, &req, &rem);
    } else if (!(rc = clock_gettime(sysclock, &now) ? errno : 0)) {
      if (CompareTime(now, req) < 0) {
        left = SubtractTime(req, now);
        if (!(rc = clock_nanosleep(CLOCK_MONOTONIC, 0, &left, 0))) {
          goto TryAgain;  // look at the guest's clock again
        }
      }
    }
  }
  if (rc) {
    errno = rc;
    rc = -1;
  }
#else
  if (!flags) {
    if (sysclock == CLOCK_REALTIME) {
      rc = nanosleep(&req, &rem);
    } else {
      rc = einval();
    }
  } else {
    struct timespec now;
    if (!(rc = clock_gettime(sysclock, &now))) {
      if (CompareTime(now, req) < 0) {
        req = SubtractTime(req, now);
        rc = nanosleep(&req, &rem);
      } else {
        rc = 0;
      }
    }
  }
#endif
  if (rc == -1 && errno == EINTR) {
    if (CheckInterrupt(m, false)) {
      if (!flags && remaddr) {
        Write64(gtimespec.sec, rem.tv_sec);
        Write64(gtimespec.nsec, rem.tv_nsec);
        OsCopyOut(m, remaddr, &gtimespec, sizeof(gtimespec));
      }
    } else {
      if (!flags) {
        req = rem;
      }
      goto TryAgain;
    }
  }
  return rc;
}

// A call that waits under a temporary signal mask: sigsuspend, pselect,
// ppoll, epoll_pwait. A handler entered from it runs under the temporary
// mask, and its sigreturn must restore the caller's own. It is delivered at
// the call's exit: a call that claimed a signal leaves the temporary mask in
// force for that, the frame takes the caller's mask (Linux's saved_sigmask),
// and from then on the mask is the handler's.
static u64 PushSigmask(struct Machine *m, u64 mask) {
  u64 old = m->sigmask;
  m->savedmask = old;
  m->tempmask = true;
  m->sigmask = mask;
  SIG_LOGF("sigmask push %" PRIx64, m->sigmask);
  return old;
}

static void PopSigmask(struct Machine *m, u64 old) {
  if (m->sigclaimed) return;
  m->sigmask = old;
  m->tempmask = false;
  CheckUnmasked(m);
  SIG_LOGF("sigmask pop %" PRIx64, m->sigmask);
}

static int SigsuspendActual(struct Machine *m, u64 mask) {
  int rc;
  u64 oldmask;
  sigset_t block_host, oldmask_host;
  unassert(!sigfillset(&block_host));
  unassert(!pthread_sigmask(SIG_BLOCK, &block_host, &oldmask_host));
  oldmask = PushSigmask(m, mask);
  NORESTART(rc, sigsuspend(&oldmask_host));
  unassert(!pthread_sigmask(SIG_SETMASK, &oldmask_host, 0));
  PopSigmask(m, oldmask);
  return rc;
}

static int SigsuspendPolyfill(struct Machine *m, u64 mask) {
  long nanos;
  u64 oldmask;
  struct timespec ts;
  oldmask = PushSigmask(m, mask);
  nanos = 1;
  while (!CheckInterrupt(m, false)) {
    if (nanos > 256) {
      if (nanos < 10 * 1000) {
#ifdef HAVE_SCHED_YIELD
        sched_yield();
#endif
      } else {
        ts = FromNanoseconds(nanos);
        if (nanosleep(&ts, 0)) {
          unassert(errno == EINTR);
          continue;
        }
      }
    }
    if (nanos < 100 * 1000 * 1000) {
      nanos <<= 1;
    }
  }
  PopSigmask(m, oldmask);
  return -1;
}

static int SysSigsuspend(struct Machine *m, i64 maskaddr, i64 sigsetsize) {
  u8 word[8];
  if (sigsetsize != 8) return einval();
  if (OsCopyIn(m, word, maskaddr, 8) == -1) return -1;
#ifdef __EMSCRIPTEN__
  return SigsuspendPolyfill(m, Read64(word));
#else
  return SigsuspendActual(m, Read64(word));
#endif
}

// The lowest signal of `set` pending for this thread, or else for the
// process (firebox#MQ8's shared set), taken out of the pending set.
static int TakeWaitedSignal(struct Machine *m, u64 set, struct SigInfo *si) {
  int sig = 0;
  u64 bits;
  LOCK(&m->system->sig_lock);
  if ((bits = m->signals & set)) {
    sig = bsf(bits) + 1;
    TakeSignal(m, sig, si);
  } else {
    sig = TakeSharedSignal(set, si);
  }
  UNLOCK(&m->system->sig_lock);
  return sig;
}

// rt_sigtimedwait (firebox#PME): takes a pending signal of `set` without
// running its handler, waiting up to the timeout for one to arrive. A signal
// outside the set that is delivered meanwhile ends the wait with EINTR, after
// its handler ran.
// The wait sleeps in steps, so a process-directed signal the host handed to
// another thread is seen within one step. Before, this was ENOSYS, and so was
// every sigtimedwait, sigwaitinfo and sigwait.
static int SysSigtimedwait(struct Machine *m, i64 setaddr, i64 infoaddr,
                           i64 tsaddr, u64 sigsetsize) {
  u64 set;
  u8 word[8];
  int sig;
  struct SigInfo si;
  struct timespec ts, now, wait, deadline;
  if (sigsetsize != 8) return einval();
  if (OsCopyIn(m, word, setaddr, 8) == -1) return -1;
  set = Read64(word) & ~(((u64)1 << (SIGKILL_LINUX - 1)) |
                         ((u64)1 << (SIGSTOP_LINUX - 1)));
  if (tsaddr) {
    if (LoadTimespecR(m, tsaddr, &ts) == -1) return -1;
    deadline = AddTime(GetTime(), ts);
  } else {
    deadline = GetMaxTime();
  }
  CatchBlockedDefaults(m, set);  // a waited-for signal must reach Blink
  while (!(sig = TakeWaitedSignal(m, set, &si))) {
    if (CheckInterrupt(m, false)) return -1;
    if (CompareTime((now = GetTime()), deadline) >= 0) return eagain();
    wait = SubtractTime(deadline, now);
    if (CompareTime(wait, FromMilliseconds(10)) > 0) {
      wait = FromMilliseconds(10);
    }
    nanosleep(&wait, 0);
  }
  if (infoaddr && m->system->abi->put_info(m, infoaddr, sig, &si) == -1) {
    return -1;
  }
  return sig;
}

static int SysSigaltstack(struct Machine *m, i64 newaddr, i64 oldaddr) {
  bool isonstack;
  int supported, unsupported;
  const struct sigaltstack_linux *ss = 0;
  supported = SS_ONSTACK_LINUX | SS_DISABLE_LINUX | SS_AUTODISARM_LINUX;
  isonstack =
      (~Read32(m->sigaltstack.flags) & SS_DISABLE_LINUX) &&
      m->system->abi->stack(m) >= Read64(m->sigaltstack.sp) &&
      m->system->abi->stack(m) <= Read64(m->sigaltstack.sp) + Read64(m->sigaltstack.size);
  if (newaddr) {
    if (isonstack) {
      LOGF("can't change sigaltstack whilst on sigaltstack");
      return eperm();
    }
    if (!(ss = (const struct sigaltstack_linux *)OsRead(m, newaddr,
                                                         sizeof(*ss)))) {
      LOGF("couldn't schlep new sigaltstack: %#" PRIx64, newaddr);
      return -1;
    }
    if ((unsupported = Read32(ss->flags) & ~supported)) {
      LOGF("unsupported %s flags: %#x", "sigaltstack", unsupported);
      return einval();
    }
    if (~Read32(ss->flags) & SS_DISABLE_LINUX) {
      if (Read64(ss->size) < m->system->abi->minsigstksz) {
        LOGF("sigaltstack ss_size=%#" PRIx64 " must be at least %#" PRIx64,
             Read64(ss->size), m->system->abi->minsigstksz);
        return enomem();
      }
      if (!OsValid(m, Read64(ss->sp), Read64(ss->size),
                         PROT_READ | PROT_WRITE)) {
        LOGF("sigaltstack ss_sp=%#" PRIx64 " ss_size=%#" PRIx64
             " didn't exist with read+write permission",
             Read64(ss->sp), Read64(ss->size));
        return -1;
      }
    }
  }
  if (oldaddr) {
    Write32(m->sigaltstack.flags,
            Read32(m->sigaltstack.flags) & ~SS_ONSTACK_LINUX);
    if (isonstack) {
      Write32(m->sigaltstack.flags,
              Read32(m->sigaltstack.flags) | SS_ONSTACK_LINUX);
    }
    OsCopyOut(m, oldaddr, &m->sigaltstack, sizeof(m->sigaltstack));
  }
  if (ss) {
    memcpy(&m->sigaltstack, ss, sizeof(*ss));
  }
  return 0;
}

static int SysClockGettime(struct Machine *m, int clock, i64 ts) {
  int rc;
  clock_t sysclock;
  struct timespec htimespec;
  struct timespec_linux gtimespec;
  if (clock == CLOCK_REALTIME_LINUX) {
    sysclock = CLOCK_REALTIME;
  } else if (XlatClock(clock, &sysclock) == -1) {
    return -1;
  }
  if ((rc = clock_gettime(sysclock, &htimespec)) != -1) {
    if (ts) {
      Write64(gtimespec.sec, htimespec.tv_sec);
      Write64(gtimespec.nsec, htimespec.tv_nsec);
      OsCopyOut(m, ts, &gtimespec, sizeof(gtimespec));
    }
  }
  return rc;
}

#ifdef HAVE_CLOCK_SETTIME
static int SysClockSettime(struct Machine *m, int clock, i64 ts) {
  clock_t sysclock;
  struct timespec ht;
  const struct timespec_linux *gt;
  if (XlatClock(clock, &sysclock) == -1) return -1;
  if (!(gt = (const struct timespec_linux *)OsRead(m, ts, sizeof(*gt)))) {
    return -1;
  }
  ht.tv_sec = Read64(gt->sec);
  ht.tv_nsec = Read64(gt->nsec);
  return clock_settime(sysclock, &ht);
}
#endif

static int SysClockGetres(struct Machine *m, int clock, i64 ts) {
  int rc;
  clock_t sysclock;
  struct timespec htimespec;
  struct timespec_linux gtimespec;
  if (XlatClock(clock, &sysclock) == -1) return -1;
  if ((rc = clock_getres(sysclock, &htimespec)) != -1) {
    if (ts) {
      Write64(gtimespec.sec, htimespec.tv_sec);
      Write64(gtimespec.nsec, htimespec.tv_nsec);
      rc = OsCopyOut(m, ts, &gtimespec, sizeof(gtimespec));
    }
  }
  return rc;
}

static int SysGettimeofday(struct Machine *m, i64 tv, i64 tz) {
  int rc;
  void *htimezonep;
  struct timeval htimeval;
  struct timeval_linux gtimeval;
#ifdef HAVE_STRUCT_TIMEZONE
  struct timezone htimezone;
  struct timezone_linux gtimezone;
  memset(&htimezone, 0, sizeof(htimezone));
  htimezonep = tz ? &htimezone : 0;
#else
  htimezonep = 0;
#endif
  if ((rc = gettimeofday(&htimeval, htimezonep)) != -1) {
    Write64(gtimeval.sec, htimeval.tv_sec);
    Write64(gtimeval.usec, htimeval.tv_usec);
    if (tv && OsCopyOut(m, tv, &gtimeval, sizeof(gtimeval)) == -1) {
      return -1;
    }
    // "If tzp is not a null pointer, the behavior is unspecified."
    // ──Quoth the POSIX.1 IEEE Std 1003.1-2017 for gettimeofday().
    if (tz) {
#ifdef HAVE_STRUCT_TIMEZONE
      Write32(gtimezone.minuteswest, htimezone.tz_minuteswest);
      Write32(gtimezone.dsttime, htimezone.tz_dsttime);
      if (OsCopyOut(m, tz, &gtimezone, sizeof(gtimezone)) == -1) {
        return -1;
      }
#else
      rc = enotsup();
#endif
    }
  }
  return rc;
}

static i64 SysTime(struct Machine *m, i64 addr) {
  u8 buf[8];
  time_t secs;
  if ((secs = time(0)) == (time_t)-1) return -1;
  if (addr) {
    Write64(buf, secs);
    if (OsCopyOut(m, addr, buf, sizeof(buf)) == -1) return -1;
  }
  return secs;
}

static i64 SysTimes(struct Machine *m, i64 bufaddr) {
  // no conversion needed thanks to getauxval(AT_CLKTCK)
  clock_t res;
  struct tms tms;
  struct tms_linux gtms;
  if ((res = times(&tms)) == (clock_t)-1) return -1;
  Write64(gtms.utime, tms.tms_utime);
  Write64(gtms.stime, tms.tms_stime);
  Write64(gtms.cutime, tms.tms_cutime);
  Write64(gtms.cstime, tms.tms_cstime);
  if (OsCopyOut(m, bufaddr, &gtms, sizeof(gtms)) == -1) return -1;
  return res;
}

static struct timespec ConvertUtimeTimespec(const struct timespec_linux *tv) {
  struct timespec ts;
  switch (Read64(tv->nsec)) {
    case UTIME_NOW_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_NOW;
      return ts;
    case UTIME_OMIT_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_OMIT;
      return ts;
    default:
      ts.tv_sec = Read64(tv->sec);
      ts.tv_nsec = Read64(tv->nsec);
      return ts;
  }
}

static struct timespec ConvertUtimeTimeval(const struct timeval_linux *tv) {
  i64 x;
  struct timespec ts;
  switch ((x = Read64(tv->usec))) {
    case UTIME_NOW_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_NOW;
      return ts;
    case UTIME_OMIT_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_OMIT;
      return ts;
    default:
      ts.tv_sec = Read64(tv->sec);
      if (0 <= x && x < 1000000) {
        ts.tv_nsec = x * 1000;
      } else {
        // make sure system call will einval
        // should not overlap with magnums above
        ts.tv_nsec = 1000000666;
      }
      return ts;
  }
}

static void ConvertUtimeTimespecs(struct timespec *ts,
                                  const struct timespec_linux *tv) {
  ts[0] = ConvertUtimeTimespec(tv + 0);
  ts[1] = ConvertUtimeTimespec(tv + 1);
}

static void ConvertUtimeTimevals(struct timespec *ts,
                                 const struct timeval_linux *tv) {
  ts[0] = ConvertUtimeTimeval(tv + 0);
  ts[1] = ConvertUtimeTimeval(tv + 1);
}

static int XlatUtimensatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
  if (x) {
    LOGF("%s() flags %d not supported", "utimensat", x);
    return -1;
  }
  return res;
}

static int SysUtime(struct Machine *m, i64 pathaddr, i64 timesaddr) {
  const char *path;
  struct timespec ts[2];
  const struct utimbuf_linux *t;
  if (!(path = OsString(m, pathaddr))) return -1;
  if (!timesaddr) return VfsUtime(AT_FDCWD, path, 0, 0);
  if ((t = (const struct utimbuf_linux *)OsRead(m, timesaddr, sizeof(*t)))) {
    ts[0].tv_sec = Read64(t->actime);
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = Read64(t->modtime);
    ts[1].tv_nsec = 0;
    return VfsUtime(AT_FDCWD, path, ts, 0);
  } else {
    return -1;
  }
}

static int SysUtimes(struct Machine *m, i64 pathaddr, i64 tvsaddr) {
  const char *path;
  struct timespec ts[2];
  const struct timeval_linux *tv;
  if (!(path = OsString(m, pathaddr))) return -1;
  if (!tvsaddr) return VfsUtime(AT_FDCWD, path, 0, 0);
  if ((tv = (const struct timeval_linux *)OsRead(
           m, tvsaddr, sizeof(struct timeval_linux) * 2))) {
    ConvertUtimeTimevals(ts, tv);
    return VfsUtime(AT_FDCWD, path, ts, 0);
  } else {
    return -1;
  }
}

static int SysFutimesat(struct Machine *m, i32 dirfd, i64 pathaddr,
                        i64 tvsaddr) {
  const char *path;
  struct timespec ts[2];
  const struct timeval_linux *tv;
  if (!(path = OsString(m, pathaddr))) return -1;
  if (!tvsaddr) return VfsUtime(GetDirFildes(dirfd), path, 0, 0);
  if ((tv = (const struct timeval_linux *)OsRead(
           m, tvsaddr, sizeof(struct timeval_linux) * 2))) {
    ConvertUtimeTimevals(ts, tv);
    return VfsUtime(GetDirFildes(dirfd), path, ts, 0);
  } else {
    return -1;
  }
}

static int SysUtimensat(struct Machine *m, i32 fd, i64 pathaddr, i64 tvsaddr,
                        i32 flags) {
  const char *path;
  struct timespec ts[2], *tsp;
  const struct timespec_linux *tv;
  if (!pathaddr) {
    path = 0;
  } else if (!(path = OsString(m, pathaddr))) {
    return -1;
  }
  if (tvsaddr) {
    if ((tv = (const struct timespec_linux *)OsRead(
             m, tvsaddr, sizeof(struct timespec_linux) * 2))) {
      ConvertUtimeTimespecs(ts, tv);
      tsp = ts;
    } else {
      return -1;
    }
  } else {
    tsp = 0;
  }
  if ((flags = XlatUtimensatFlags(flags)) == -1) return -1;
  if (path) {
    return VfsUtime(GetDirFildes(fd), path, tsp, flags);
  } else {
    if (flags) {
      LOGF("%s() flags %d not supported", "utimensat(path=null)", flags);
      return einval();
    }
    return VfsFutime(fd, tsp);
  }
}

static int LoadFdSet(struct Machine *m, int nfds, fd_set *fds, i64 addr) {
  u64 w;
  int fd;
  unsigned o;
  const u64 *p;
  if ((p = (const u64 *)OsReadWrite(m, addr, FD_SETSIZE_LINUX / 8))) {
    FD_ZERO(fds);
    for (fd = 0; fd < nfds; fd += 64) {
      w = p[fd >> 6];
      while (w) {
        o = bsr(w);
        w &= ~((u64)1 << o);
        if (fd + o < nfds) {
          FD_SET(fd + o, fds);
        }
      }
    }
    return 0;
  } else {
    return -1;
  }
}

static int SaveFdSet(struct Machine *m, int nfds, const fd_set *fds, i64 addr) {
  int fd;
  u8 p[FD_SETSIZE_LINUX / 8] = {0};
  for (fd = 0; fd < nfds; ++fd) {
    if (FD_ISSET(fd, fds)) {
      p[fd >> 3] |= 1 << (fd & 7);
    }
  }
  return OsCopyOut(m, addr, p, FD_SETSIZE_LINUX / 8);
}

// Where the host's POLLPRI is another name for POLLIN, asking for urgent data
// would report ordinary data as urgent. Such a host can't tell them apart, so
// it isn't asked; it still reports errors and hang-ups.
#if POLLPRI == POLLIN
#define HOST_POLLPRI 0
#else
#define HOST_POLLPRI POLLPRI
#endif

static const struct {
  int guest;
  int host;
} kPollEvents[] = {
    {POLLIN_LINUX, POLLIN},          //
    {POLLPRI_LINUX, HOST_POLLPRI},   //
    {POLLOUT_LINUX, POLLOUT},        //
    {POLLRDNORM_LINUX, POLLRDNORM},  //
    {POLLWRNORM_LINUX, POLLWRNORM},  //
#ifdef POLLRDHUP
    {POLLRDHUP_LINUX, POLLRDHUP},  //
#endif
};

static int XlatPollEvents(int asked) {
  int i, ev = 0;
  for (i = 0; i < ARRAYLEN(kPollEvents); ++i) {
    if (asked & kPollEvents[i].guest) ev |= kPollEvents[i].host;
  }
  return ev;
}

// Two of the guest's bits can be one at the host, so only what was asked for
// is reported, besides errors and hang-ups, which always are.
static int UnxlatPollEvents(int asked, int revents) {
  int i, ev = 0;
  for (i = 0; i < ARRAYLEN(kPollEvents); ++i) {
    if ((asked & kPollEvents[i].guest) && (revents & kPollEvents[i].host)) {
      ev |= kPollEvents[i].guest;
    }
  }
  if (revents & (POLLERR | POLLNVAL)) ev |= POLLERR_LINUX;
  if (revents & POLLHUP) ev |= POLLHUP_LINUX;
  return ev;
}

static i32 Select(struct Machine *m,          //
                  i32 nfds,                   //
                  i64 readfds_addr,           //
                  i64 writefds_addr,          //
                  i64 exceptfds_addr,         //
                  struct timespec *timeoutp,  //
                  const u64 *sigmaskp_guest) {
  int fildes, rc;
  i32 setsize;
  u64 oldmask_guest = 0;
  fd_set readfds, writefds, exceptfds, readyreadfds, readywritefds,
      readyexceptfds;
  struct pollfd hfds[1];
  struct timespec now, wait, remain, deadline = {0};
  struct Fd *fd;
  int (*poll_impl)(struct pollfd *, nfds_t, int);
  if (timeoutp) {
    deadline = AddTime(GetTime(), *timeoutp);
  }
  setsize = MIN(FD_SETSIZE, FD_SETSIZE_LINUX);
  if (nfds < 0 || nfds > setsize) {
    LOGF("select() nfds=%d can't exceed %d on this platform", nfds, setsize);
    return einval();
  }
  if (readfds_addr) {
    if (LoadFdSet(m, nfds, &readfds, readfds_addr) == -1) {
      return -1;
    }
  } else {
    FD_ZERO(&readfds);
  }
  if (writefds_addr) {
    if (LoadFdSet(m, nfds, &writefds, writefds_addr) == -1) {
      return -1;
    }
  } else {
    FD_ZERO(&writefds);
  }
  if (exceptfds_addr) {
    if (LoadFdSet(m, nfds, &exceptfds, exceptfds_addr) == -1) {
      return -1;
    }
  } else {
    FD_ZERO(&exceptfds);
  }
  FD_ZERO(&readyreadfds);
  FD_ZERO(&readywritefds);
  FD_ZERO(&readyexceptfds);
  if (sigmaskp_guest) {
    oldmask_guest = PushSigmask(m, *sigmaskp_guest);
  }
  for (;;) {
    if (CheckInterrupt(m, false)) {
      rc = eintr();
      break;
    }
    rc = 0;
    for (fildes = 0; fildes < nfds; ++fildes) {
      if (!FD_ISSET(fildes, &readfds) && !FD_ISSET(fildes, &writefds) &&
          !FD_ISSET(fildes, &exceptfds)) {
        continue;
      }
    TryAgain:
      if (CheckInterrupt(m, false)) {
        rc = eintr();
        break;
      }
      LOCK(&m->system->fds.lock);
      if ((fd = GetFd(&m->system->fds, fildes))) {
        unassert(fd->cb);
        unassert(poll_impl = fd->cb->poll);
      } else {
        poll_impl = 0;
      }
      UNLOCK(&m->system->fds.lock);
      if (fd) {
        hfds[0].fd = fildes;
        hfds[0].events = ((FD_ISSET(fildes, &readfds) ? POLLIN : 0) |
                          (FD_ISSET(fildes, &writefds) ? POLLOUT : 0) |
                          (FD_ISSET(fildes, &exceptfds) ? HOST_POLLPRI : 0));
        switch (poll_impl(hfds, 1, 0)) {
          case 0:
            break;
          case 1:
            // as in Linux's select, an error or a hang-up is readable, and an
            // error is writable: the call it announces doesn't block
            if (FD_ISSET(fildes, &readfds) &&
                (hfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
              ++rc;
              FD_SET(fildes, &readyreadfds);
              FD_CLR(fildes, &readfds);
            }
            if (FD_ISSET(fildes, &writefds) &&
                (hfds[0].revents & (POLLOUT | POLLERR | POLLNVAL))) {
              ++rc;
              FD_SET(fildes, &readywritefds);
              FD_CLR(fildes, &writefds);
            }
            if (FD_ISSET(fildes, &exceptfds) &&
                (hfds[0].revents & HOST_POLLPRI)) {
              ++rc;
              FD_SET(fildes, &readyexceptfds);
              FD_CLR(fildes, &exceptfds);
            }
            break;
          case -1:
            if (errno == EINTR) {
              goto TryAgain;
            }
            rc = -1;
            goto BreakLoop;
        }
      } else {
        rc = ebadf();
        break;
      }
    }
  BreakLoop:
    if (rc || (timeoutp && CompareTime(now = GetTime(), deadline) >= 0)) {
      break;
    }
    if (timeoutp) {
      wait = FromMilliseconds(kPollingMs);
      remain = SubtractTime(deadline, now);
      if (CompareTime(remain, wait) < 0) {
        wait = remain;
      }
    } else {
      wait = FromMilliseconds(kPollingMs);
    }
    nanosleep(&wait, 0);
  }
  if (sigmaskp_guest) {
    PopSigmask(m, oldmask_guest);
  }
  if (rc != -1) {
    if ((readfds_addr &&
         SaveFdSet(m, nfds, &readyreadfds, readfds_addr) == -1) ||
        (writefds_addr &&
         SaveFdSet(m, nfds, &readywritefds, writefds_addr) == -1) ||
        (exceptfds_addr &&
         SaveFdSet(m, nfds, &readyexceptfds, exceptfds_addr) == -1)) {
      return -1;
    }
  }
#ifndef DISABLE_NONPOSIX
  if (timeoutp) {
    now = GetTime();
    if (CompareTime(now, deadline) < 0) {
      *timeoutp = SubtractTime(deadline, now);
    } else {
      *timeoutp = GetZeroTime();
    }
  }
#endif
  return rc;
}

static i32 SysSelect(struct Machine *m, i32 nfds, i64 readfds_addr,
                     i64 writefds_addr, i64 exceptfds_addr, i64 timeout_addr) {
  i32 rc;
  struct timespec timeout, *timeoutp;
#ifndef DISABLE_NONPOSIX
  struct timeval_linux timeout_linux;
#endif
  const struct timeval_linux *timeoutp_linux;
  if (timeout_addr) {
    if ((timeoutp_linux = (const struct timeval_linux *)OsReadWrite(
             m, timeout_addr, sizeof(*timeoutp_linux)))) {
      timeout.tv_sec = Read64(timeoutp_linux->sec);
      timeout.tv_nsec = Read64(timeoutp_linux->usec);
      if (0 <= timeout.tv_sec &&
          (0 <= timeout.tv_nsec && timeout.tv_nsec < 1000000)) {
        timeout.tv_nsec *= 1000;
        timeoutp = &timeout;
      } else {
        return einval();
      }
    } else {
      return -1;
    }
  } else {
    timeoutp = 0;
    memset(&timeout, 0, sizeof(timeout));
  }
  rc =
      Select(m, nfds, readfds_addr, writefds_addr, exceptfds_addr, timeoutp, 0);
#ifndef DISABLE_NONPOSIX
  if (timeout_addr) {
    Write64(timeout_linux.sec, timeout.tv_sec);
    Write64(timeout_linux.usec, (timeout.tv_nsec + 999) / 1000);
    OsCopyOut(m, timeout_addr, &timeout_linux, sizeof(timeout_linux));
  }
#endif
  return rc;
}

static i32 SysPselect(struct Machine *m, i32 nfds, i64 readfds_addr,
                      i64 writefds_addr, i64 exceptfds_addr, i64 timeout_addr,
                      i64 pselect6_addr) {
  i32 rc;
  u64 sigmask, *sigmaskp;
  const struct sigset_linux *sm;
  const struct pselect6_linux *ps;
  struct timespec timeout, *timeoutp;
#ifndef DISABLE_NONPOSIX
  struct timespec_linux timeout_linux;
#endif
  if (timeout_addr) {
    if (LoadTimespecRW(m, timeout_addr, &timeout) == -1) return -1;
    timeoutp = &timeout;
  } else {
    timeoutp = 0;
    memset(&timeout, 0, sizeof(timeout));
  }
  if (pselect6_addr) {
    if ((ps = (const struct pselect6_linux *)OsRead(m, pselect6_addr,
                                                     sizeof(*ps)))) {
      if (Read64(ps->sigmaskaddr)) {
        if (Read64(ps->sigmasksize) == 8) {
          if ((sm = (const struct sigset_linux *)OsRead(
                   m, Read64(ps->sigmaskaddr), sizeof(*sm)))) {
            sigmask = Read64(sm->sigmask);
            sigmaskp = &sigmask;
          } else {
            return -1;
          }
        } else {
          return einval();
        }
      } else {
        sigmaskp = 0;
      }
    } else {
      return -1;
    }
  } else {
    sigmaskp = 0;
  }
  rc = Select(m, nfds, readfds_addr, writefds_addr, exceptfds_addr, timeoutp,
              sigmaskp);
#ifndef DISABLE_NONPOSIX
  if (timeout_addr) {
    Write64(timeout_linux.sec, timeout.tv_sec);
    Write64(timeout_linux.nsec, timeout.tv_nsec);
    OsCopyOut(m, timeout_addr, &timeout_linux, sizeof(timeout_linux));
  }
#endif
  return rc;
}

static int Poll(struct Machine *m, i64 fdsaddr, u64 nfds,
                struct timespec deadline) {
  long i;
  u64 gfdssize;
  struct Fd *fd;
  int fildes, rc, ev;
  struct pollfd hfds[1];
  struct pollfd_linux *gfds;
  struct timespec now, wait, remain;
  int (*poll_impl)(struct pollfd *, nfds_t, int);
  if (!ckd_mul(&gfdssize, nfds, sizeof(struct pollfd_linux)) &&
      gfdssize <= 0x7ffff000) {
    if ((gfds = (struct pollfd_linux *)AddToFreeList(m, malloc(gfdssize)))) {
      rc = 0;
      OsCopyIn(m, gfds, fdsaddr, gfdssize);
      for (;;) {
        // also with no descriptors: arm64 has no pause(2), and its libcs
        // call ppoll(0, 0, 0, 0), which only a signal ends (firebox#TC6)
        if (CheckInterrupt(m, false)) {
          rc = eintr();
          break;
        }
        for (i = 0; i < nfds; ++i) {
        TryAgain:
          if (CheckInterrupt(m, false)) {
            rc = eintr();
            break;
          }
          fildes = Read32(gfds[i].fd);
          LOCK(&m->system->fds.lock);
          if ((fd = GetFd(&m->system->fds, fildes))) {
            unassert(fd->cb);
            unassert(poll_impl = fd->cb->poll);
          } else {
            poll_impl = 0;
          }
          UNLOCK(&m->system->fds.lock);
          if (fd) {
            hfds[0].fd = fildes;
            ev = Read16(gfds[i].events);
            hfds[0].events = XlatPollEvents(ev);
            switch (poll_impl(hfds, 1, 0)) {
              case 0:
                Write16(gfds[i].revents, 0);
                break;
              case 1:
                ++rc;
                ev = UnxlatPollEvents(ev, hfds[0].revents);
                if (!ev) ev |= POLLERR_LINUX;
                Write16(gfds[i].revents, ev);
                break;
              case -1:
                if (errno == EINTR) {
                  goto TryAgain;
                }
                ++rc;
                Write16(gfds[i].revents, POLLERR_LINUX);
                break;
              default:
                break;
            }
          } else if (fildes < 0) {
            Write16(gfds[i].revents, 0);  // an entry the caller switched off
          } else {
            ++rc;
            Write16(gfds[i].revents, POLLNVAL_LINUX);
          }
        }
        if (rc || CompareTime((now = GetTime()), deadline) >= 0) {
          break;
        }
        wait = FromMilliseconds(kPollingMs);
        remain = SubtractTime(deadline, now);
        if (CompareTime(remain, wait) < 0) {
          wait = remain;
        }
        nanosleep(&wait, 0);
      }
      if (rc != -1) {
        OsCopyOut(m, fdsaddr, gfds, nfds * sizeof(*gfds));
      }
    } else {
      rc = enomem();
    }
    return rc;
  } else {
    return einval();
  }
}

static int SysPoll(struct Machine *m, i64 fdsaddr, u64 nfds, i32 timeout_ms) {
  struct timespec deadline;
  if (timeout_ms < 0) {
    deadline = GetMaxTime();
  } else {
    deadline = AddTime(GetTime(), FromMilliseconds(timeout_ms));
  }
  return Poll(m, fdsaddr, nfds, deadline);
}

static int SysPpoll(struct Machine *m, i64 fdsaddr, u64 nfds, i64 timeoutaddr,
                    i64 sigmaskaddr, u64 sigsetsize) {
  int rc;
  u64 oldmask = 0;
  const struct sigset_linux *sm;
  struct timespec_linux timeout_linux;
  struct timespec now, timeout, remain, deadline;
  if (sigmaskaddr) {
    if (sigsetsize != 8) return einval();
    if ((sm = (const struct sigset_linux *)OsRead(m, sigmaskaddr,
                                                   sizeof(*sm)))) {
      oldmask = PushSigmask(m, Read64(sm->sigmask));
    } else {
      return -1;
    }
  }
  if (!CheckInterrupt(m, false)) {
    if (timeoutaddr) {
      if (LoadTimespecRW(m, timeoutaddr, &timeout) == -1) {
        if (sigmaskaddr) PopSigmask(m, oldmask);
        return -1;
      }
      deadline = AddTime(GetTime(), timeout);
      rc = Poll(m, fdsaddr, nfds, deadline);
      now = GetTime();
      if (CompareTime(now, deadline) >= 0) {
        remain = FromMilliseconds(0);
      } else {
        remain = SubtractTime(deadline, now);
      }
      Write64(timeout_linux.sec, remain.tv_sec);
      Write64(timeout_linux.nsec, remain.tv_nsec);
      OsCopyOut(m, timeoutaddr, &timeout_linux, sizeof(timeout_linux));
    } else {
      rc = Poll(m, fdsaddr, nfds, GetMaxTime());
    }
  } else {
    rc = -1;
  }
  if (sigmaskaddr) {
    PopSigmask(m, oldmask);
  }
  return rc;
}

// Enters the handlers of all signals that are due, at the exit of a call that
// succeeded. Each frame holds the state below it, the call's result included,
// so the result must not be written over the handler's argument.
static void DeliverDueSignals(struct Machine *m) {
  m->system->abi->result(m, 0);
  while (SettleSignals(m, false)) {
    m->interrupted = true;
  }
}

static int SysSigprocmask(struct Machine *m, int how, i64 setaddr,
                          i64 oldsetaddr, u64 sigsetsize) {
  u64 set;
  u8 word[8];
  sigset_t ss;
  const u8 *neu;
  if (sigsetsize != 8) {
    return einval();
  }
  if (how != SIG_BLOCK_LINUX &&    //
      how != SIG_UNBLOCK_LINUX &&  //
      how != SIG_SETMASK_LINUX) {
    return einval();
  }
  if (setaddr) {
    if (!(neu = (const u8 *)OsRead(m, setaddr, 8))) {
      return -1;
    }
  } else {
    neu = 0;
  }
  if (oldsetaddr) {
    SIG_LOGF("sigmask read %" PRIx64, m->sigmask);
    Write64(word, m->sigmask);
    if (OsCopyOut(m, oldsetaddr, word, 8) == -1) {
      return -1;
    }
  }
  if (setaddr) {
    set = Read64(neu);
    if (how == SIG_BLOCK_LINUX) {
      m->sigmask |= set;
    } else if (how == SIG_UNBLOCK_LINUX) {
      m->sigmask &= ~set;
    } else if (how == SIG_SETMASK_LINUX) {
      m->sigmask = set;
    } else {
      __builtin_unreachable();
    }
    XlatLinuxToSigset(&ss, m->sigmask & ((u64)1 << (SIGTSTP_LINUX - 1) |
                                         (u64)1 << (SIGTTIN_LINUX - 1) |
                                         (u64)1 << (SIGTTOU_LINUX - 1)));
    sigprocmask(SIG_BLOCK, &ss, 0);
    CatchBlockedDefaults(m, m->sigmask);  // firebox#PME
    RouteSharedSignals(m);  // firebox#MQ8: a shared pending one may be ours now
  }
  DeliverDueSignals(m);
  return 0;
}

static int SysSigpending(struct Machine *m, i64 setaddr) {
  u8 word[8];
  // the thread's own pending signals and the process's (firebox#MQ8)
  Write64(word, (m->signals | SharedPendingSignals()) & m->sigmask);
  return OsCopyOut(m, setaddr, word, 8);
}

static bool IsValidThreadId(struct System *s, int tid) {
  return tid == s->pid ||
         (kMinThreadId <= tid && tid < kMinThreadId + kMaxThreadIds);
}

// Sends sig to a thread of this process, into its own pending set.
static int SendSignalToThread(struct Machine *m, int tid, int sig,
                              const struct SigInfo *si) {
#ifdef HAVE_THREADS
  int err = 0;
  bool found = false;
  struct Dll *e;
  struct Machine *m2;
#endif
  if (tid == m->tid) {
    if (!sig) return 0;
    if (sig == SIGSTOP_LINUX || sig == SIGKILL_LINUX) {
      return raise(XlatSignal(sig));
    }
    if (QueueSignal(m, sig, si) == -1) return -1;
    SignalfdNotify(sig);
    // its handler is entered before the call returns, unless it is blocked
    if (~m->sigmask & ((u64)1 << (sig - 1))) DeliverDueSignals(m);
    return 0;
  }
#ifdef HAVE_THREADS
  LOCK(&m->system->machines_lock);
  for (e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    m2 = MACHINE_CONTAINER(e);
    if (m2->tid != tid) continue;
    found = true;
    // firebox#NA6: these act on the whole process, and only the host
    // knows whether it may (a namespace's init discards both when they
    // come from inside it). Queued here, the target took the default
    // action itself: it killed its siblings, freed its machine, and
    // re-raised into a host that discarded the signal for pid 1, so the
    // run ended as SIGSEGV. As the calling-thread case does, after the
    // thread id has been checked.
    if (sig == SIGKILL_LINUX || sig == SIGSTOP_LINUX) break;
    if (!sig) {
      err = pthread_kill(m2->thread, 0);
    } else if (QueueSignal(m2, sig, si) == -1) {
      err = errno;
    } else {
      atomic_store_explicit(&m2->attention, true, memory_order_seq_cst);
      SignalfdNotify(sig);
      err = pthread_kill(m2->thread, SIGSYS);
    }
    break;
  }
  UNLOCK(&m->system->machines_lock);
  if (found) {
    if (sig == SIGKILL_LINUX || sig == SIGSTOP_LINUX) {
      return kill(m->system->pid, XlatSignal(sig));
    }
    if (!err) return 0;
    errno = err;
    return -1;
  }
#endif
  // the leader exits before its process: it stays a zombie, which any signal
  // can be sent to
  return tid == m->system->pid ? 0 : esrch();
}

// A signal this process sends itself is routed by Blink, not the host:
// the host may hand it to any of its threads, including one whose guest
// thread has already exited (it is then lost) or one that cannot wake the
// thread that should take it (firebox#7KG). Stop, kill and the job-control
// signals keep the host path, which acts on the whole process. The signals
// Blink keeps for itself on the host (SEGV, PIPE, FPE, ...) are routed here
// too (firebox#NA6): on the host path SIGPIPE was ignored and SIGFPE had no
// handler, so `trap ... PIPE; kill -PIPE $$` never ran the trap.
static bool IsRoutedByBlink(struct Machine *m, int pid, int sig) {
#ifdef HAVE_THREADS
  return pid == m->system->pid && 1 <= sig && sig <= 64 &&
         sig != SIGKILL_LINUX && sig != SIGSTOP_LINUX && sig != SIGCONT_LINUX &&
         sig != SIGTSTP_LINUX && sig != SIGTTIN_LINUX && sig != SIGTTOU_LINUX;
#else
  return false;
#endif
}

// Sends a signal to this process. It is pending for the process before a
// thread is chosen, so it can't be lost with a thread that exits.
static int SendSignalToProcess(struct Machine *m, int sig,
                               const struct SigInfo *si) {
  if (QueueSignal(0, sig, si) == -1) return -1;
  SignalfdNotify(sig);
  if (DueSignals(m) & ((u64)1 << (sig - 1))) {
    // its handler is entered before the call returns
    DeliverDueSignals(m);
  } else {
    LOCK(&m->system->machines_lock);
    WakeForSharedSignals(m->system, m, (u64)1 << (sig - 1));
    UNLOCK(&m->system->machines_lock);
  }
  return 0;
}

static int SysKill(struct Machine *m, int pid, int sig) {
  if (IsRoutedByBlink(m, pid, sig)) {
    return SendSignalToProcess(m, sig,
                               &(struct SigInfo){.code = SI_USER_LINUX,
                                                 .pid = m->system->pid,
                                                 .uid = getuid()});
  }
  return kill(pid, sig ? XlatSignal(sig) : 0);
}

static int SysTkill(struct Machine *m, int tid, int sig) {
  if (tid < 1) return einval();
  if (!(0 <= sig && sig <= 64)) return einval();
  if (tid != m->tid && !IsValidThreadId(m->system, tid)) return esrch();
  return SendSignalToThread(m, tid, sig,
                            &(struct SigInfo){.code = SI_TKILL_LINUX,
                                              .pid = m->system->pid,
                                              .uid = getuid()});
}

// The siginfo of sigqueue() and pthread_sigqueue(). Only its own process may
// be told that the kernel, kill() or tkill() sent a signal.
static int LoadSigInfo(struct Machine *m, int pid, i64 addr,
                       struct SigInfo *si) {
  u8 b[128];
  if (OsCopyIn(m, b, addr, sizeof(b)) == -1) return -1;
  si->err = Read32(b + 4);
  si->code = Read32(b + 8);
  si->pid = Read32(b + 16);
  si->uid = Read32(b + 20);
  si->value = Read64(b + 24);
  if ((si->code >= 0 || si->code == SI_TKILL_LINUX) && pid != m->system->pid) {
    return eperm();
  }
  return 0;
}

// To another process the host carries it, as SI_QUEUE from this one: with the
// value as wide as the host's pointer, and no other si_code.
static int QueueToOtherProcess(int pid, int sig, const struct SigInfo *si) {
#if defined(__linux__) || defined(__wasi__)
  int syssig = 0;
  union sigval v;
  if (si->code != SI_QUEUE_LINUX) {
    LOGF("si_code %d can't be sent to another process", si->code);
    return enosys();
  }
  if (sig && (syssig = XlatSignal(sig)) == -1) return -1;
  v.sival_ptr = (void *)(uintptr_t)si->value;
  return sigqueue(pid, syssig, v);
#else
  return enosys();
#endif
}

static int SysSigqueueinfo(struct Machine *m, int pid, int sig, i64 addr) {
  struct SigInfo si;
  if (LoadSigInfo(m, pid, addr, &si) == -1) return -1;
  if (!(0 <= sig && sig <= 64)) return einval();
  if (IsRoutedByBlink(m, pid, sig)) return SendSignalToProcess(m, sig, &si);
  return QueueToOtherProcess(pid, sig, &si);
}

static int SysTgsigqueueinfo(struct Machine *m, int pid, int tid, int sig,
                             i64 addr) {
  struct SigInfo si;
  if (pid < 1 || tid < 1) return einval();
  if (LoadSigInfo(m, pid, addr, &si) == -1) return -1;
  if (!(0 <= sig && sig <= 64)) return einval();
  if (pid == m->system->pid) return SendSignalToThread(m, tid, sig, &si);
  // the host reaches another process's leader through the process, and has no
  // call for its other threads
  if (tid == pid) return QueueToOtherProcess(pid, sig, &si);
  if (kill(pid, 0) == -1) return -1;
  return enosys();
}

static int SysTgkill(struct Machine *m, int pid, int tid, int sig) {
  if (pid < 1 || tid < 1) return einval();
  if (pid != m->system->pid) return eperm();
#ifdef HAVE_THREADS
  return SysTkill(m, tid, sig);
#else
  if (tid != pid) return esrch();
  return SysKill(m, tid, sig);
#endif
}

static int SysPause(struct Machine *m) {
  int rc;
  NORESTART(rc, pause());
  return rc;
}

static int SysSetsid(struct Machine *m) {
  return setsid();
}

static i32 SysGetsid(struct Machine *m, i32 pid) {
  return getsid(pid);
}

static int SysGetpid(struct Machine *m) {
  return m->system->pid;
}

static int SysGettid(struct Machine *m) {
  return m->tid;
}

static int SysGetppid(struct Machine *m) {
  return getppid();
}

static int SysGetuid(struct Machine *m) {
  return getuid();
}

static int SysGetgid(struct Machine *m) {
  return getgid();
}

static int SysGeteuid(struct Machine *m) {
  return geteuid();
}

static int SysGetegid(struct Machine *m) {
  return getegid();
}

static i32 SysGetgroups(struct Machine *m, i32 size, i64 addr) {
  gid_t *group;
  u8 i32buf[4];
  int i, ngroups;
  long ngroups_max;
  if (size < 0) return einval();
  if (!size) {
    return getgroups(0, 0);
  } else {
    // POSIX.1 recommends adding 1 to ngroups_max but the Linux manual
    // says this can result in EINVAL. Apple M1 says NGROUPS_MAX is 16
    // even though it usually returns 18 groups or more...
#ifdef __APPLE__
    ngroups_max = size;
#else
    // the libc may state POSIX's old 32, also where it takes more
    ngroups_max = MAX(sysconf(_SC_NGROUPS_MAX), 65536);
#endif
    size = MIN(size, ngroups_max);
    if (!OsValid(m, addr, (size_t)size * 4, PROT_WRITE)) return -1;
    if (!(group = (gid_t *)AddToFreeList(m, malloc(size * sizeof(gid_t))))) {
      return -1;
    }
    if ((ngroups = getgroups(size, group)) != -1) {
      for (i = 0; i < ngroups; ++i) {
        Write32(i32buf, group[i]);
        OsCopyOut(m, addr + (size_t)i * 4, i32buf, 4);
      }
    }
    return ngroups;
  }
}

static i32 SysSetgroups(struct Machine *m, i32 size, i64 addr) {
#ifdef HAVE_SETGROUPS
  int i;
  gid_t *group;
  const u8 *group_linux;
  if (size < 0 || size > 65536) return einval();
  if (!size) return setgroups(0, 0);
  if (!(group_linux = (const u8 *)OsRead(m, addr, (size_t)size * 4)) ||
      !(group = (gid_t *)AddToFreeList(m, malloc(size * sizeof(gid_t))))) {
    return -1;
  }
  for (i = 0; i < size; ++i) {
    group[i] = Read32(group_linux + (size_t)i * 4);
  }
  return setgroups(size, group);
#else
  return enosys();
#endif
}

static i32 SysSetresuid(struct Machine *m,  //
                        u32 real,           //
                        u32 effective,      //
                        u32 saved) {
#ifdef HAVE_SETRESUID
  return setresuid(real, effective, saved);
#elif defined(HAVE_SETREUID)
  // we're going to assume "saved uids" don't exist if the platform
  // doesn't provide the api for changing them. this lets us ignore
  // complexity regarding how setruid() vs. setresuid() impact uids
  return setreuid(real, effective);
#else
  if (real == -1 && effective == -1) return 0;
  if (real == -1) return seteuid(effective);
  if (real != effective) return enosys();
  return setuid(real);
#endif
}

static i32 SysSetresgid(struct Machine *m,  //
                        u32 real,           //
                        u32 effective,      //
                        u32 saved) {
#ifdef HAVE_SETRESUID  // configure asks once for both
  return setresgid(real, effective, saved);
#elif defined(HAVE_SETREUID)
  // we're going to assume "saved gids" don't exist if the platform
  // doesn't provide the api for changing them. this lets us ignore
  // complexity regarding how setrgid() vs. setresgid() impact gids
  return setregid(real, effective);
#else
  if (real == -1 && effective == -1) return 0;
  if (real == -1) return setegid(effective);
  if (real != effective) return enosys();
  return setgid(real);
#endif
}

static int SysSetreuid(struct Machine *m, u32 real, u32 effective) {
#ifdef HAVE_SETRESUID
  // If the real user ID is set (i.e., ruid is not -1) or the effective
  // user ID is set to a value not equal to the previous real user ID,
  // the saved set-user-ID will be set to the new effective user ID.
  // ──Quoth the Linux Programmer's Manual § setreuid()
  if (real != -1 || (effective != -1 && effective != getuid())) {
    if (effective == -1) effective = geteuid();
    return setresuid(real, effective, effective);
  } else {
    return setresuid(real, effective, -1);
  }
#else
  return SysSetresuid(m, real, effective, -1);
#endif
}

static int SysSetregid(struct Machine *m, u32 real, u32 effective) {
#ifdef HAVE_SETRESUID
  if (real != -1 || (effective != -1 && effective != getgid())) {
    if (effective == -1) effective = getegid();
    return setresgid(real, effective, effective);
  } else {
    return setresgid(real, effective, -1);
  }
#else
  return SysSetresgid(m, real, effective, -1);
#endif
}

static i32 SysGetresuid(struct Machine *m,  //
                        i64 realaddr,       //
                        i64 effectiveaddr,  //
                        i64 savedaddr) {
  u8 *real = 0;
  u8 *saved = 0;
  u8 *effective = 0;
  uid_t uid, euid, suid;
  if ((realaddr && !(real = (u8 *)OsWrite(m, realaddr, 4))) ||
      (savedaddr && !(saved = (u8 *)OsWrite(m, savedaddr, 4))) ||
      (effectiveaddr && !(effective = (u8 *)OsWrite(m, effectiveaddr, 4)))) {
    return -1;
  }
#ifdef HAVE_SETRESUID
  if (getresuid(&uid, &euid, &suid) == -1) return -1;
#else
  uid = getuid();
  euid = geteuid();
  suid = euid;
#endif
  if (real) Write32(real, uid);
  if (saved) Write32(saved, suid);
  if (effective) Write32(effective, euid);
  return 0;
}

static i32 SysGetresgid(struct Machine *m,  //
                        i64 realaddr,       //
                        i64 effectiveaddr,  //
                        i64 savedaddr) {
  u8 *real = 0;
  u8 *saved = 0;
  u8 *effective = 0;
  gid_t gid, egid, sgid;
  if ((realaddr && !(real = (u8 *)OsWrite(m, realaddr, 4))) ||
      (savedaddr && !(saved = (u8 *)OsWrite(m, savedaddr, 4))) ||
      (effectiveaddr && !(effective = (u8 *)OsWrite(m, effectiveaddr, 4)))) {
    return -1;
  }
#ifdef HAVE_SETRESUID
  if (getresgid(&gid, &egid, &sgid) == -1) return -1;
#else
  gid = getgid();
  egid = getegid();
  sgid = egid;
#endif
  if (real) Write32(real, gid);
  if (saved) Write32(saved, sgid);
  if (effective) Write32(effective, egid);
  return 0;
}

static int SysSchedYield(struct Machine *m) {
#ifdef HAVE_SCHED_YIELD
  return sched_yield();
#else
  return 0;
#endif
}

static int SysUmask(struct Machine *m, int mask) {
  return umask(mask);
}

static int SysSetuid(struct Machine *m, int uid) {
  return setuid(uid);
}

static int SysSetgid(struct Machine *m, int gid) {
  return setgid(gid);
}

static int SysGetpgid(struct Machine *m, int pid) {
  return getpgid(pid);
}

static int SysGetpgrp(struct Machine *m) {
  return getpgid(0);
}

static int SysAlarm(struct Machine *m, unsigned seconds) {
  return alarm(seconds);
}

static int SysSetpgid(struct Machine *m, int pid, int gid) {
  return setpgid(pid, gid);
}

static int SysCreat(struct Machine *m, i64 path, int mode) {
  return SysOpenat(m, AT_FDCWD_LINUX, path,
                   O_WRONLY_LINUX | O_CREAT_LINUX | O_TRUNC_LINUX, mode);
}

static int SysAccess(struct Machine *m, i64 path, int mode) {
  return SysFaccessat(m, AT_FDCWD_LINUX, path, mode);
}

static int SysStat(struct Machine *m, i64 path, i64 st) {
  return SysFstatat(m, AT_FDCWD_LINUX, path, st, 0);
}

static int SysLstat(struct Machine *m, i64 path, i64 st) {
  return SysFstatat(m, AT_FDCWD_LINUX, path, st, AT_SYMLINK_NOFOLLOW_LINUX);
}

static int SysOpen(struct Machine *m, i64 path, int flags, int mode) {
  return SysOpenat(m, AT_FDCWD_LINUX, path, flags, mode);
}

static int SysAccept(struct Machine *m, int fd, i64 sa, i64 sas) {
  return SysAccept4(m, fd, sa, sas, 0);
}

static int SysSchedSetparam(struct Machine *m, int pid, i64 paramaddr) {
  if (pid < 0 || !paramaddr) return einval();
  return 0;
}

static int SysSchedGetparam(struct Machine *m, int pid, i64 paramaddr) {
  u8 param[8];
  if (pid < 0 || !paramaddr) return einval();
  Write32(param, 0);
  OsCopyOut(m, paramaddr, param, 8);
  return 0;
}

static int SysSchedSetscheduler(struct Machine *m, int pid, int policy,
                                i64 paramaddr) {
  if (pid < 0 || !paramaddr) return einval();
  return 0;
}

static int SysSchedGetscheduler(struct Machine *m, int pid) {
  if (pid < 0) return einval();
  return SCHED_OTHER_LINUX;
}

static int SysSchedGetPriorityMax(struct Machine *m, int policy) {
  return 0;
}

static int SysSchedGetPriorityMin(struct Machine *m, int policy) {
  return 0;
}

static int SysPipe(struct Machine *m, i64 pipefds_addr) {
  return SysPipe2(m, pipefds_addr, 0);
}

#ifdef HAVE_EPOLL_PWAIT1

static i32 SysEpollCreate1(struct Machine *m, i32 flags) {
  struct Fd *fd;
  int lim, fildes, oflags, sysflags;
  oflags = 0;
  sysflags = 0;
  if (flags & EPOLL_CLOEXEC_LINUX) {
    oflags |= O_CLOEXEC;
    sysflags |= EPOLL_CLOEXEC;
    flags &= ~EPOLL_CLOEXEC_LINUX;
  }
  if (flags) {
    LOGF("unsupported %s flags: %#x", "epoll_create1", flags);
    return einval();
  }
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  if ((fildes = epoll_create1(sysflags)) != -1) {
    if (fildes >= lim) {
      close(fildes);
      fildes = emfile();
    } else {
      if (!EpollAdopt(fildes)) {
        close(fildes);
        return enomem();
      }
      LOCK(&m->system->fds.lock);
      unassert(fd = AddFd(&m->system->fds, fildes, oflags));
      fd->cb = GetEpollFdCb();
      UNLOCK(&m->system->fds.lock);
    }
  }
  return fildes;
}

static i32 SysEpollCreate(struct Machine *m, i32 size) {
  if (size <= 0) return einval();
  return SysEpollCreate1(m, 0);
}

static i32 SysEpollCtl(struct Machine *m, i32 epfd, i32 op, i32 fd,
                       i64 eventaddr) {
  bool had;
  u64 old;
  struct epoll_event epe, *pepe;
  const struct OsAbi *abi = m->system->abi;
  const u8 *gepe = 0;
  switch (op) {
    case EPOLL_CTL_DEL_LINUX:
      pepe = 0;
      break;
    case EPOLL_CTL_ADD_LINUX:
    case EPOLL_CTL_MOD_LINUX:
      if (!(gepe = (const u8 *)OsRead(m, eventaddr, abi->event_size))) {
        return -1;
      }
      epe.events = Read32(gepe);
      // the host carries the descriptor; the guest's data stays here
      memset(&epe.data, 0, sizeof(epe.data));
      epe.data.fd = fd;
      pepe = &epe;
      break;
    default:
      return einval();
  }
  // firebox#CDX: the data is recorded before the host can report the
  // descriptor to a thread already in epoll_wait, and a DEL leaves it in
  // place for an event harvested just before (see EpollRemember).
  if (pepe && !EpollRemember(epfd, fd, Read64(gepe + abi->event_data),
                             &had, &old)) {
    return -1;
  }
  if (epoll_ctl(epfd, op, fd, pepe) == -1) {
    if (pepe) EpollRestore(epfd, fd, had, old);
    return -1;
  }
  return 0;
}

static i32 EpollPwait(struct Machine *m, i32 epfd, i64 eventsaddr,
                      i32 maxevents, struct timespec deadline, i64 sigmaskaddr,
                      u64 sigsetsize) {
  i32 i, rc;
  u64 oldmask_guest = 0;
  sigset_t block, oldmask;
  struct epoll_event *events;
  struct timespec now, waitfor;
  const struct OsAbi *abi = m->system->abi;
  u8 *gevents;
  const struct sigset_linux *sigmaskp_guest = 0;
  if (maxevents <= 0) return einval();
  if (sigmaskaddr) {
    if (sigsetsize != 8) return einval();
    if (!(sigmaskp_guest = (const struct sigset_linux *)OsRead(
              m, sigmaskaddr, sizeof(*sigmaskp_guest)))) {
      return -1;
    }
  }
  if (!OsValid(m, eventsaddr,
                     maxevents * abi->event_size,
                     PROT_WRITE) ||
      !(events = (struct epoll_event *)AddToFreeList(
            m, calloc(maxevents, sizeof(struct epoll_event)))) ||
      !(gevents = (u8 *)AddToFreeList(
            m, calloc(maxevents, abi->event_size)))) {
    return -1;
  }
  unassert(!sigfillset(&block));
  unassert(!pthread_sigmask(SIG_BLOCK, &block, &oldmask));
  if (sigmaskp_guest) {
    oldmask_guest = PushSigmask(m, Read64(sigmaskp_guest->sigmask));
  }
  if (!CheckInterrupt(m, false)) {
    do {
      now = GetTime();
      if (CompareTime(now, deadline) < 0) {
        waitfor = SubtractTime(deadline, now);
      } else {
        waitfor = GetZeroTime();
      }
#if defined(HAVE_EPOLL_PWAIT2) && !defined(MUSL_CROSS_MAKE)
      rc = epoll_pwait2(epfd, events, maxevents, &waitfor, &oldmask);
#else
      rc = epoll_pwait(epfd, events, maxevents,
                       ConvertTimeToInt(ToMilliseconds(waitfor)), &oldmask);
#endif
      if (rc == -1 && errno == EINTR) {
        if (CheckInterrupt(m, false)) {
          break;
        }
      } else {
        break;
      }
    } while (1);
  } else {
    rc = -1;
  }
  if (sigmaskp_guest) {
    PopSigmask(m, oldmask_guest);
  }
  unassert(!pthread_sigmask(SIG_SETMASK, &oldmask, 0));
  if (rc != -1) {
    for (i = 0; i < rc; ++i) {
      u8 *event = gevents + i * abi->event_size;
      Write32(event, events[i].events);
      Write64(event + abi->event_data, EpollRecall(epfd, events[i].data.fd));
    }
    unassert(!OsCopyOut(m, eventsaddr, gevents,
                              rc * abi->event_size));
  }
  return rc;
}

static i32 SysEpollPwait(struct Machine *m, i32 epfd, i64 eventsaddr,
                         i32 maxevents, i32 timeout, i64 sigmaskaddr,
                         u64 sigsetsize) {
  struct timespec deadline;
  if (timeout >= 0) {
    deadline = AddTime(GetTime(), FromMilliseconds(timeout));
  } else {
    deadline = GetMaxTime();
  }
  return EpollPwait(m, epfd, eventsaddr, maxevents, deadline, sigmaskaddr,
                    sigsetsize);
}

static i32 SysEpollPwait2(struct Machine *m, i32 epfd, i64 eventsaddr,
                          i32 maxevents, i64 timeoutaddr, i64 sigmaskaddr,
                          u64 sigsetsize) {
  struct timespec ts, deadline;
  if (timeoutaddr) {
    if (LoadTimespecR(m, timeoutaddr, &ts) == -1) return -1;
    deadline = AddTime(GetTime(), ts);
  } else {
    deadline = GetMaxTime();
  }
  return EpollPwait(m, epfd, eventsaddr, maxevents, deadline, sigmaskaddr,
                    sigsetsize);
}

static int SysEpollWait(struct Machine *m, i32 epfd, i64 eventsaddr,
                        i32 maxevents, i32 timeout) {
  return SysEpollPwait(m, epfd, eventsaddr, maxevents, timeout, 0, 8);
}

#endif /* HAVE_EPOLL_PWAIT1 */

void OsSyscall(struct Machine *m, const struct OsCall *call,
               const struct OsAbi *abi) {
  size_t mark;
  u64 result;
  const u64 *args = call->args;
  enum OsService service = abi->decode(call->number);
  unassert(!m->nofault);
  if (service == kOs_clock_gettime) {
    // clock_gettime() is
    //   1) called frequently,
    //   2) latency sensitive, and
    //   3) usually implemented as a VDSO.
    // Therefore we exempt it from system call tracing.
    result = SysClockGettime(m, args[0], args[1]);
    abi->result(m, result != -1 ? result : -(XlatErrno(errno) & 0xfff));
    return;
  }
  STATISTIC(++syscalls);
  // make sure blinkenlights display is up to date before performing any
  // potentially blocking operations which would otherwise freeze things
  if (m->system->redraw && m->tid == m->system->pid) {
    m->system->redraw(true);
  }
  // unlike pure opcodes where we'll confidently longjmp out of segfault
  // handlers, system calls are too complex to do that safely, and it is
  // therefore of the highest importance that they never crash under any
  // circumstances. in order to do ensure that we need to lock any pages
  // the system call accesses, so the user can't munmap() them away from
  // some other thread. since we don't want to slow down instructions by
  // adding locking logic to the tranlation lookaside buffer, we need to
  // ensure any memory references the system call performs will tlb miss
  m->insyscall = true;
  if (!m->sysdepth++) {
    atomic_store_explicit(&m->invalidated, true, memory_order_relaxed);
  }
  // to make system calls simpler and safer, any temporary memory that's
  // allocated will be added to a free list to be collected later. since
  // OsSyscall() is potentially recursive when SA_RESTART signals happen
  // we need to save the current mark, so we don't collect parent's data
  mark = m->freelist.n;
  m->interrupted = false;
  switch (service) {
    SYSCALL(3, read, SysRead, STRACE_READ);
    SYSCALL(3, write, SysWrite, STRACE_WRITE);
    SYSCALL(3, open, SysOpen, STRACE_OPEN);
    SYSCALL(1, close, SysClose, STRACE_CLOSE);
    SYSCALL(2, stat, SysStat, STRACE_STAT);
    SYSCALL(2, fstat, SysFstat, STRACE_FSTAT);
    SYSCALL(2, lstat, SysLstat, STRACE_LSTAT);
    SYSCALL(3, poll, SysPoll, STRACE_3);
    SYSCALL(3, lseek, SysLseek, STRACE_LSEEK);
    SYSCALL(6, mmap, SysMmap, STRACE_MMAP);
    SYSCALL(4, pread, SysPread, STRACE_PREAD);
    SYSCALL(4, pwrite, SysPwrite, STRACE_PWRITE);
    SYSCALL(5, select, SysSelect, STRACE_SELECT);
    SYSCALL(5, mremap, SysMremap, STRACE_5);
    SYSCALL(6, pselect6, SysPselect, STRACE_6);
    SYSCALL(3, msync, SysMsync, STRACE_3);
    SYSCALL(2, mlock, SysMlock, STRACE_2);
    SYSCALL(3, mlock2, SysMlock2, STRACE_3);
    SYSCALL(2, munlock, SysMunlock, STRACE_2);
    SYSCALL(1, mlockall, SysMlockall, STRACE_1);
    SYSCALL(0, munlockall, SysMunlockall, STRACE_0);
    SYSCALL(3, mprotect, SysMprotect, STRACE_MPROTECT);
    SYSCALL(2, munmap, SysMunmap, STRACE_MUNMAP);
    SYSCALL(4, rt_sigaction, SysSigaction, STRACE_SIGACTION);
    SYSCALL(4, rt_sigprocmask, SysSigprocmask, STRACE_SIGPROCMASK);
    SYSCALL(3, ioctl, SysIoctl, STRACE_3);
    SYSCALL(3, readv, SysReadv, STRACE_READV);
    SYSCALL(3, writev, SysWritev, STRACE_WRITEV);
    SYSCALL(2, access, SysAccess, STRACE_ACCESS);
    SYSCALL(3, faccessat, SysFaccessat, STRACE_FACCESSAT);
    SYSCALL(4, faccessat2, SysFaccessat2, STRACE_FACCESSAT2);
    SYSCALL(0, sched_yield, SysSchedYield, STRACE_0);
    SYSCALL(3, madvise, SysMadvise, STRACE_3);
    SYSCALL(1, dup, SysDup1, STRACE_DUP);
    SYSCALL(2, dup2, SysDup2, STRACE_DUP2);
    SYSCALL(0, pause, SysPause, STRACE_PAUSE);
    SYSCALL(2, nanosleep, SysNanosleep, STRACE_NANOSLEEP);
    SYSCALL(2, getitimer, SysGetitimer, STRACE_2);
    SYSCALL(1, alarm, SysAlarm, STRACE_ALARM);
    SYSCALL(3, setitimer, SysSetitimer, STRACE_3);
    SYSCALL(0, getpid, SysGetpid, STRACE_GETPID);
    SYSCALL(0, gettid, SysGettid, STRACE_GETTID);
    SYSCALL(1, uname, SysUname, STRACE_1);
    SYSCALL(3, fcntl, SysFcntl, STRACE_FCNTL);
    SYSCALL(2, flock, SysFlock, STRACE_2);
    SYSCALL(1, fsync, SysFsync, STRACE_FSYNC);
    SYSCALL(1, fdatasync, SysFdatasync, STRACE_FDATASYNC);
    SYSCALL(2, truncate, SysTruncate, STRACE_TRUNCATE);
    SYSCALL(2, ftruncate, SysFtruncate, STRACE_FTRUNCATE);
    SYSCALL(2, getcwd, SysGetcwd, STRACE_GETCWD);
    SYSCALL(1, chdir, SysChdir, STRACE_CHDIR);
    SYSCALL(1, fchdir, SysFchdir, STRACE_FCHOWN);
    SYSCALL(2, rename, SysRename, STRACE_RENAME);
    SYSCALL(2, mkdir, SysMkdir, STRACE_MKDIR);
    SYSCALL(1, rmdir, SysRmdir, STRACE_RMDIR);
    SYSCALL(2, creat, SysCreat, STRACE_CREAT);
    SYSCALL(2, link, SysLink, STRACE_LINK);
    SYSCALL(1, unlink, SysUnlink, STRACE_UNLINK);
    SYSCALL(2, symlink, SysSymlink, STRACE_SYMLINK);
    SYSCALL(3, readlink, SysReadlink, STRACE_READLINK);
    SYSCALL(2, chmod, SysChmod, STRACE_CHMOD);
    SYSCALL(2, fchmod, SysFchmod, STRACE_FCHOWN);
    SYSCALL(3, chown, SysChown, STRACE_CHOWN);
    SYSCALL(3, fchown, SysFchown, STRACE_FCHOWN);
    SYSCALL(3, lchown, SysLchown, STRACE_LCHOWN);
    SYSCALL(5, fchownat, SysFchownat, STRACE_CHOWNAT);
    SYSCALL(1, umask, SysUmask, STRACE_UMASK);
    SYSCALL(2, gettimeofday, SysGettimeofday, STRACE_2);
    SYSCALL(2, getrlimit, SysGetrlimit, STRACE_GETRLIMIT);
    SYSCALL(2, getrusage, SysGetrusage, STRACE_2);
    SYSCALL(1, times, SysTimes, STRACE_1);
    SYSCALL(0, getpgrp, SysGetpgrp, STRACE_GETPGRP);
    SYSCALL(0, setsid, SysSetsid, STRACE_SETSID);
    SYSCALL(2, getgroups, SysGetgroups, STRACE_2);
    SYSCALL(1, getpgid, SysGetpgid, STRACE_GETPGID);
    SYSCALL(1, getsid, SysGetsid, STRACE_1);
    SYSCALL(1, rt_sigpending, SysSigpending, STRACE_1);
    SYSCALL(2, statfs, SysStatfs, STRACE_2);
    SYSCALL(2, fstatfs, SysFstatfs, STRACE_2);
    SYSCALL(2, setpgid, SysSetpgid, STRACE_2);
    SYSCALL(0, getuid, SysGetuid, STRACE_GETUID);
    SYSCALL(0, getgid, SysGetgid, STRACE_GETGID);
    SYSCALL(1, setuid, SysSetuid, STRACE_SETUID);
    SYSCALL(1, setgid, SysSetgid, STRACE_SETGID);
    SYSCALL(0, geteuid, SysGeteuid, STRACE_GETEUID);
    SYSCALL(0, getegid, SysGetegid, STRACE_GETEGID);
    SYSCALL(0, getppid, SysGetppid, STRACE_GETPPID);
    SYSCALL(2, setreuid, SysSetreuid, STRACE_SETREUID);
    SYSCALL(2, setregid, SysSetregid, STRACE_SETREGID);
    SYSCALL(2, rt_sigsuspend, SysSigsuspend, STRACE_SIGSUSPEND);
    SYSCALL(4, rt_sigtimedwait, SysSigtimedwait, STRACE_4);
    SYSCALL(3, rt_sigqueueinfo, SysSigqueueinfo, STRACE_3);
    SYSCALL(4, rt_tgsigqueueinfo, SysTgsigqueueinfo, STRACE_4);
    SYSCALL(2, sigaltstack, SysSigaltstack, STRACE_2);
    SYSCALL(3, mknod, SysMknod, STRACE_3);
    SYSCALL(2, arch_prctl, abi->arch_prctl, STRACE_2);
    SYSCALL(2, setrlimit, SysSetrlimit, STRACE_SETRLIMIT);
    SYSCALL(0, sync, SysSync, STRACE_SYNC);
    SYSCALL(3, getdents, SysGetdents, STRACE_3);
    SYSCALL(1, set_tid_address, SysSetTidAddress, STRACE_1);
    SYSCALL(4, fadvise, SysFadvise, STRACE_4);
#ifdef HAVE_CLOCK_SETTIME
    SYSCALL(2, clock_settime, SysClockSettime, STRACE_2);
#endif
    SYSCALL(2, clock_getres, SysClockGetres, STRACE_2);
    SYSCALL(4, clock_nanosleep, SysClockNanosleep, STRACE_CLOCK_SLEEP);
    SYSCALL(2, utime, SysUtime, STRACE_2);
    SYSCALL(2, utimes, SysUtimes, STRACE_2);
    SYSCALL(3, futimesat, SysFutimesat, STRACE_3);
    SYSCALL(4, utimensat, SysUtimensat, STRACE_UTIMENSAT);
    SYSCALL(4, openat, SysOpenat, STRACE_OPENAT);
    SYSCALL(3, mkdirat, SysMkdirat, STRACE_MKDIRAT);
    SYSCALL(4, fstatat, SysFstatat, STRACE_FSTATAT);
    SYSCALL(5, statx, SysStatx, STRACE_5);
    SYSCALL(1, unshare, SysUnshare, STRACE_1);
    SYSCALL(3, unlinkat, SysUnlinkat, STRACE_UNLINKAT);
    SYSCALL(4, renameat, SysRenameat, STRACE_RENAMEAT);
    SYSCALL(5, linkat, SysLinkat, STRACE_LINKAT);
    SYSCALL(3, symlinkat, SysSymlinkat, STRACE_SYMLINKAT);
    SYSCALL(4, readlinkat, SysReadlinkat, STRACE_READLINKAT);
    SYSCALL(3, fchmodat, SysFchmodat, STRACE_FCHMODAT);
#ifndef DISABLE_SOCKETS
    SYSCALL(3, socket, SysSocket, STRACE_SOCKET);
    SYSCALL(3, connect, SysConnect, STRACE_CONNECT);
    SYSCALL(3, accept, SysAccept, STRACE_ACCEPT);
    SYSCALL(4, accept4, SysAccept4, STRACE_ACCEPT4);
    SYSCALL(6, sendto, SysSendto, STRACE_SENDTO);
    SYSCALL(6, recvfrom, SysRecvfrom, STRACE_RECVFROM);
    SYSCALL(3, sendmsg, SysSendmsg, STRACE_3);
    SYSCALL(3, recvmsg, SysRecvmsg, STRACE_3);
#ifndef DISABLE_NONPOSIX
    SYSCALL(4, sendmmsg, SysSendmmsg, STRACE_4);
    SYSCALL(5, recvmmsg, SysRecvmmsg, STRACE_5);
#endif
    SYSCALL(2, shutdown, SysShutdown, STRACE_2);
    SYSCALL(3, bind, SysBind, STRACE_BIND);
    SYSCALL(2, listen, SysListen, STRACE_LISTEN);
    SYSCALL(3, getsockname, SysGetsockname, STRACE_GETSOCKNAME);
    SYSCALL(3, getpeername, SysGetpeername, STRACE_GETPEERNAME);
    SYSCALL(5, setsockopt, SysSetsockopt, STRACE_5);
    SYSCALL(5, getsockopt, SysGetsockopt, STRACE_5);
#endif /* DISABLE_SOCKETS */
#ifdef HAVE_FORK
    SYSCALL(0, fork, SysFork, STRACE_FORK);
#ifndef DISABLE_NONPOSIX
    SYSCALL(0, vfork, SysVfork, STRACE_VFORK);
#endif
    SYSCALL(4, wait4, SysWait4, STRACE_WAIT4);
    SYSCALL(2, kill, SysKill, STRACE_KILL);
#endif /* HAVE_FORK */
#ifdef HAVE_THREADS
    SYSCALL(6, futex, SysFutex, STRACE_FUTEX);
#endif
#if defined(HAVE_FORK) || defined(HAVE_THREADS)
    SYSCALL(1, pipe, SysPipe, STRACE_PIPE);
#ifndef DISABLE_NONPOSIX
    SYSCALL(2, pipe2, SysPipe2, STRACE_PIPE2);
#endif
    SYSCALL(6, clone, SysClone, STRACE_CLONE);
    SYSCALL(2, tkill, SysTkill, STRACE_TKILL);
    SYSCALL(3, tgkill, SysTgkill, STRACE_3);
    SYSCALL(3, execve, SysExecve, STRACE_3);
    SYSCALL(5, execveat, SysExecveat, STRACE_5);
    SYSCALL(4, socketpair, SysSocketpair, STRACE_SOCKETPAIR);
    SYSCALL(2, set_robust_list, SysSetRobustList, STRACE_2);
    SYSCALL(3, get_robust_list, SysGetRobustList, STRACE_3);
    SYSCALL(2, getpriority, SysGetpriority, STRACE_2);
    SYSCALL(3, setpriority, SysSetpriority, STRACE_3);
    SYSCALL(2, sched_set_param, SysSchedSetparam, STRACE_2);
    SYSCALL(2, sched_get_param, SysSchedGetparam, STRACE_2);
    SYSCALL(3, sched_set_scheduler, SysSchedSetscheduler, STRACE_3);
    SYSCALL(1, sched_get_scheduler, SysSchedGetscheduler, STRACE_1);
    SYSCALL(1, sched_get_priority_max, SysSchedGetPriorityMax,
            STRACE_1);
    SYSCALL(1, sched_get_priority_min, SysSchedGetPriorityMin,
            STRACE_1);
#ifndef DISABLE_NONPOSIX
    SYSCALL(3, sched_set_affinity, SysSchedSetaffinity, STRACE_3);
#endif
#endif /* defined(HAVE_FORK) || defined(HAVE_THREADS) */
#ifndef DISABLE_NONPOSIX
    SYSCALL(4, sendfile, SysSendfile, STRACE_4);
    SYSCALL(3, sched_get_affinity, SysSchedGetaffinity, STRACE_3);
    SYSCALL(1, brk, SysBrk, STRACE_1);
    SYSCALL(1, sysinfo, SysSysinfo, STRACE_1);
    SYSCALL(2, setgroups, SysSetgroups, STRACE_2);
    SYSCALL(3, setresuid, SysSetresuid, STRACE_SETRESUID);
    SYSCALL(3, getresuid, SysGetresuid, STRACE_3);
    SYSCALL(3, setresgid, SysSetresgid, STRACE_SETRESGID);
    SYSCALL(3, getresgid, SysGetresgid, STRACE_3);
    SYSCALL(5, prctl, SysPrctl, STRACE_5);
#if !defined(DISABLE_OVERLAYS) || !defined(DISABLE_VFS)
    SYSCALL(1, chroot, SysChroot, STRACE_CHROOT);
#endif
#ifndef DISABLE_VFS
    SYSCALL(5, mount, SysMount, STRACE_MOUNT);
#endif
    SYSCALL(3, dup3, SysDup3, STRACE_DUP3);
    SYSCALL(4, mknodat, SysMknodat, STRACE_4);
    SYSCALL(4, preadv, SysPreadv, STRACE_PREADV);
    SYSCALL(4, pwritev, SysPwritev, STRACE_PWRITEV);
    SYSCALL(4, prlimit, SysPrlimit, STRACE_PRLIMIT);
    SYSCALL(5, ppoll, SysPpoll, STRACE_5);
    SYSCALL(5, renameat2, SysRenameat2, STRACE_RENAMEAT2);
    SYSCALL(3, getrandom, SysGetrandom, STRACE_GETRANDOM);
    SYSCALL(6, preadv2, SysPreadv2, STRACE_PREADV2);
    SYSCALL(6, pwritev2, SysPwritev2, STRACE_PWRITEV2);
    SYSCALL(3, close_range, SysCloseRange, STRACE_3);
#ifdef HAVE_EPOLL_PWAIT1
    SYSCALL(1, epoll_create, SysEpollCreate, STRACE_1);
    SYSCALL(1, epoll_create1, SysEpollCreate1, STRACE_1);
    SYSCALL(4, epoll_ctl, SysEpollCtl, STRACE_4);
    SYSCALL(4, epoll_wait, SysEpollWait, STRACE_4);
    SYSCALL(6, epoll_pwait, SysEpollPwait, STRACE_6);
    SYSCALL(6, epoll_pwait2, SysEpollPwait2, STRACE_6);
#endif /* HAVE_EPOLL_PWAIT1 */
#ifdef HAVE_EVENTFD
    SYSCALL(1, eventfd, SysEventfd, STRACE_1);
    SYSCALL(2, eventfd2, SysEventfd2, STRACE_2);
    SYSCALL(3, signalfd, SysSignalfd, STRACE_3);
    SYSCALL(4, signalfd4, SysSignalfd4, STRACE_4);
#endif
#ifdef HAVE_TIMERFD
    SYSCALL(2, timerfd_create, SysTimerfdCreate, STRACE_2);
    SYSCALL(4, timerfd_settime, SysTimerfdSettime, STRACE_4);
    SYSCALL(2, timerfd_gettime, SysTimerfdGettime, STRACE_2);
#endif
#endif /* DISABLE_NONPOSIX */
    case kOs_exit:
      SYS_LOGF("%s(%#" PRIx64 ")", "exit", args[0]);
      SysExit(m, args[0]);
    case kOs_exit_group:
      SYS_LOGF("%s(%#" PRIx64 ")", "exit_group", args[0]);
      SysExitGroup(m, args[0]);
    case kOs_rt_sigreturn:
      SigRestore(m);
      m->interrupted = true;  // preserve restored result
      break;
    case kOs_copy_file_range:
      // avoid noisy copy_file_range() feature check in cosmo
    case kOs_landlock_create_ruleset:
      // avoid noisy landlock_create_ruleset() feature check in cosmo
    case kOs_cosmo_probe:
      // Cosmopolitan uses this number to trigger ENOSYS for testing.
      if (!m->system->iscosmo) goto DefaultCase;
      result = enosys();
      break;
    case kOs_time:
      // time() is also noisy in some environments.
      result = SysTime(m, args[0]);
      break;
    default:
    DefaultCase:
      LOGF("missing syscall 0x%03" PRIx64, call->number);
      result = enosys();
      break;
  }
  if (!m->interrupted) {
    abi->result(m, result != -1 ? result : -(XlatErrno(errno) & 0xfff));
  }
  unassert(--m->sysdepth >= 0);
  CollectPageLocks(m);
  unassert(!m->pagelocks.i || m->sysdepth);
  CollectGarbage(m, mark);
  m->insyscall = false;
}
