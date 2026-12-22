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
#include "blink/signal.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/bitscan.h"
#include "blink/endian.h"
#include "blink/fdevent.h"
#include "blink/osabi.h"
#include "blink/linux.h"
#include "blink/log.h"
#include "blink/macros.h"
#include "blink/syscall.h"
#include "blink/thread.h"
#include "blink/util.h"
#include "blink/xlat.h"

bool IsSignalIgnoredByDefault(int sig) {
  return sig == SIGURG_LINUX ||   //
         sig == SIGCONT_LINUX ||  //
         sig == SIGCHLD_LINUX ||  //
         sig == SIGWINCH_LINUX;
}

// firebox#NA6: the init of a pid namespace is SIGNAL_UNKILLABLE. Linux's
// get_signal discards a signal whose action is the default for it, unless
// the signal is SIGKILL or SIGSTOP (which only an ancestor namespace can get
// to it). A guest at pid 1 is that init: Firebox runs the program as pid 1
// unless --init is given, as Docker does. The host applies the rule to a
// signal whose host disposition is SIG_DFL, but Blink catches many signals
// itself (INT, TERM, HUP and QUIT always, a self-directed kill always) and
// takes the default action for them. That action re-raised the signal with
// the host's default, the host discarded it for pid 1, and Abort() then
// ended the run as a SIGSEGV death: `kill -TERM $$` in an arm64 or x86-64
// guest exited 139 where Linux carries on. A forced synchronous fault is not
// this path (the fault handlers call TerminateSignal directly), as Linux's
// force_sig_fault clears SIGNAL_UNKILLABLE.
bool IsDiscardedByInit(struct System *s, int sig) {
  return s->pid == 1 && sig != SIGKILL_LINUX && sig != SIGSTOP_LINUX;
}

bool IsSignalSerious(int sig) {
  return sig == SIGFPE_LINUX ||   //
         sig == SIGILL_LINUX ||   //
         sig == SIGBUS_LINUX ||   //
         sig == SIGQUIT_LINUX ||  //
         sig == SIGTRAP_LINUX ||  //
         sig == SIGSEGV_LINUX ||  //
         sig == SIGSTOP_LINUX ||  //
         sig == SIGKILL_LINUX;
}

void DeliverSignal(struct Machine *m, int sig, int code) {
  DeliverSignalInfo(m, sig, &(struct SigInfo){.code = code});
}

void DeliverSignalInfo(struct Machine *m, int sig, const struct SigInfo *si) {
  struct OsAction *hand = &m->system->hands[sig - 1];
  m->system->abi->deliver(m, sig, si);
  // firebox#NA6: SA_RESETHAND makes the handler one-shot. Linux resets the
  // handler to SIG_DFL as it delivers (the flags, SA_RESETHAND included,
  // read back unchanged), so a second signal takes the default action.
  // Blink accepted the flag and kept the handler. Every caller holds
  // sig_lock, which SyncHostSignal needs.
  if (hand->flags & SA_RESETHAND_LINUX) {
    hand->handler = SIG_DFL_LINUX;
    SyncHostSignal(m->system, sig);
  }
}

void SigRestore(struct Machine *m) {
  m->system->abi->restore(m);
}

// Linux's next_signal: the lowest number first, but those an instruction can
// raise before all others, even when they were sent. Every handler due at once
// is entered before the first one runs, so the last one taken runs first.
static int NextSignal(u64 signals) {
  const u64 sync = (u64)1 << (SIGILL_LINUX - 1) |   //
                   (u64)1 << (SIGTRAP_LINUX - 1) |  //
                   (u64)1 << (SIGBUS_LINUX - 1) |   //
                   (u64)1 << (SIGFPE_LINUX - 1) |   //
                   (u64)1 << (SIGSEGV_LINUX - 1) |  //
                   (u64)1 << (SIGSYS_LINUX - 1);
  return bsf(signals & sync ? signals & sync : signals) + 1;
}

static u64 SharedDueSignals(struct Machine *);

static int ConsumeSignalImpl(struct Machine *m, int *delivered) {
  int sig;
  i64 handler;
  u64 signals;
  struct SigInfo si;
  struct Machine *from;
  if (delivered) *delivered = 0;
  // look for a pending signal that isn't currently masked, the thread's own
  // before the process's, as Linux's dequeue_signal does
  while (DueSignals(m)) {
    from = m;
    if (!(signals = m->signals & ~m->sigmask)) {
      from = 0;
      if (!(signals = SharedDueSignals(m))) continue;
    }
    sig = NextSignal(signals);
    handler = m->system->hands[sig - 1].handler;
    if (m->claiming && handler != SIG_DFL_LINUX && handler != SIG_IGN_LINUX) {
      // a blocking call asks whether a handler is due, and leaves it pending
      if (delivered) *delivered = sig;
      return 0;
    }
    if (!TakeSignal(from, sig, &si)) continue;
    if (handler == SIG_DFL_LINUX) {
      if (IsSignalIgnoredByDefault(sig) || IsDiscardedByInit(m->system, sig)) {
        SYS_LOGF("ignoring %s", DescribeSignal(sig));
        return 0;
      } else {
        SIG_LOGF("default action is to terminate upon signal %s",
                 DescribeSignal(sig));
        return sig;
      }
    } else if (handler == SIG_IGN_LINUX) {
      SYS_LOGF("explicitly ignoring %s", DescribeSignal(sig));
      return 0;
    }
    if (delivered) {
      *delivered = sig;
    }
    DeliverSignalInfo(m, sig, &si);
    return 0;
  }
  return 0;
}

int ConsumeSignal(struct Machine *m, int *delivered) {
  int rc;
  if (m->metal) return 0;
  LOCK(&m->system->sig_lock);
  rc = ConsumeSignalImpl(m, delivered);
  UNLOCK(&m->system->sig_lock);
  // the handler's mask may block a signal that was this thread's to take:
  // another one takes it now, not when the handler ends
  if (SharedPendingSignals() & m->sigmask) RouteSharedSignals(m);
  return rc;
}

// A call's temporary mask is over: a signal only it was blocking is due now,
// whether it waits for this thread or for the process.
void CheckUnmasked(struct Machine *m) {
  if (DueSignals(m)) {
    atomic_store_explicit(&m->attention, true, memory_order_seq_cst);
  }
}

////////////////////////////////////////////////////////////////////////////////
// pending signals
//
// Linux keeps two pending sets, the thread's own (tkill) and the process's
// (kill, a timer, a child's exit), and an entry with the siginfo for every
// signal in them. So does this (firebox#YD9). A signal of a number below 32
// that is already pending in a set is dropped, and the first sender's siginfo
// stays. Real-time signals queue, each with its own, oldest first.
//
// Before, siginfo had one record per signal number for the whole process. Of
// several threads sent one signal, the first took the record and the others
// were told SI_KERNEL and pid 0. glibc's cancel handler ignores such a signal
// and pthread_cancel does not send another, so pthread_join never returned.
//
// firebox#MQ8: the process's set belongs to no thread. A signal from outside
// (a child's SIGCHLD, another process's kill) reaches whichever host thread
// the host picks, and that guest thread may block it while another waits for
// it, as Bun's waiter thread waits for SIGCHLD while every other thread blocks
// it. It stays in the process's set until a thread that does not block it
// takes it: the leader if it can, as in Linux's complete_signal, else any
// other. A main thread waiting in pause() for its timer would otherwise wait
// forever while a worker ran the handler. WakeForSharedSignals wakes them.
//
// The entries are changed from the host's signal handler too, so they sit in
// a fixed pool under a lock that is only held with every host signal blocked.
// It is a leaf: nothing else is locked under it. The bits (Machine::signals,
// g_sigshared) change only under it, and may be read without.

#define kMaxPending 1024

static struct {
  _Atomic(bool) lock;
  int used;  // entries of pool ever handed out
  struct Machine *leader;
  struct Pending {
    struct Pending *next;
    struct Machine *to;  // null for the process
    int sig;
    struct SigInfo si;
  } *first, *spare, pool[kMaxPending];
} g_pending;

static _Atomic(u64) g_sigshared;

void BlockHostSignals(sigset_t *old) {
  sigset_t all;
  sigfillset(&all);
  pthread_sigmask(SIG_SETMASK, &all, old);
}

static void LockPending(sigset_t *old) {
  BlockHostSignals(old);
  while (atomic_exchange_explicit(&g_pending.lock, true,
                                  memory_order_acquire)) {
#ifdef HAVE_SCHED_YIELD
    sched_yield();
#endif
  }
}

static void UnlockPending(const sigset_t *old) {
  atomic_store_explicit(&g_pending.lock, false, memory_order_release);
  pthread_sigmask(SIG_SETMASK, old, 0);
}

static void SetPendingBit(struct Machine *to, u64 bit) {
  if (to) {
    to->signals |= bit;
  } else {
    atomic_fetch_or_explicit(&g_sigshared, bit, memory_order_acq_rel);
  }
}

static void ClearPendingBit(struct Machine *to, u64 bit) {
  if (to) {
    to->signals &= ~bit;
  } else {
    atomic_fetch_and_explicit(&g_sigshared, ~bit, memory_order_acq_rel);
  }
}

static void ReleasePending(struct Pending **link) {
  struct Pending *p = *link;
  *link = p->next;
  p->next = g_pending.spare;
  g_pending.spare = p;
}

// Puts sig into a thread's pending set, or the process's when `to` is null.
// Without siginfo it is the kernel's (SI_KERNEL). Async-signal-safe.
int QueueSignal(struct Machine *to, int sig, const struct SigInfo *si) {
  int rc = 0;
  sigset_t old;
  struct Pending *p, **link;
  u64 bit = (u64)1 << (sig - 1);
  LockPending(&old);
  if (sig < SIGRTMIN_LINUX &&
      ((to ? to->signals : SharedPendingSignals()) & bit)) {
    // it is pending already, and stays the one it is
  } else {
    if ((p = g_pending.spare)) {
      g_pending.spare = p->next;
    } else if (g_pending.used < kMaxPending) {
      p = g_pending.pool + g_pending.used++;
    }
    if (p) {
      p->to = to;
      p->sig = sig;
      p->next = 0;
      p->si = si ? *si : (struct SigInfo){.code = SI_KERNEL_LINUX};
      for (link = &g_pending.first; *link;) link = &(*link)->next;
      *link = p;
      SetPendingBit(to, bit);
    } else if (sig >= SIGRTMIN_LINUX && si && si->code != SI_USER_LINUX) {
      // Linux's answer when RLIMIT_SIGPENDING is used up
      errno = EAGAIN;
      rc = -1;
    } else {
      SetPendingBit(to, bit);  // the signal still arrives, without a sender
    }
  }
  UnlockPending(&old);
  return rc;
}

// Takes the oldest pending sig out of a set, and tells who sent it. False if
// there is none, because another thread was faster.
bool TakeSignal(struct Machine *to, int sig, struct SigInfo *si) {
  bool got;
  sigset_t old;
  struct Pending **link;
  u64 bit = (u64)1 << (sig - 1);
  *si = (struct SigInfo){.code = SI_USER_LINUX};
  LockPending(&old);
  if ((got = !!((to ? to->signals : SharedPendingSignals()) & bit))) {
    for (link = &g_pending.first; *link; link = &(*link)->next) {
      if ((*link)->to == to && (*link)->sig == sig) {
        *si = (*link)->si;
        ReleasePending(link);
        break;
      }
    }
    // real-time signals may have more behind it
    for (; *link; link = &(*link)->next) {
      if ((*link)->to == to && (*link)->sig == sig) break;
    }
    if (!*link) ClearPendingBit(to, bit);
  }
  UnlockPending(&old);
  return got;
}

// Discards sig from every thread's pending set and the process's.
void DropPendingSignal(struct System *s, int sig) {
  sigset_t old;
  struct Dll *e;
  struct Pending **link;
  u64 bit = (u64)1 << (sig - 1);
  LOCK(&s->machines_lock);
  LockPending(&old);
  for (link = &g_pending.first; *link;) {
    if ((*link)->sig == sig) {
      ReleasePending(link);
    } else {
      link = &(*link)->next;
    }
  }
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    ClearPendingBit(MACHINE_CONTAINER(e), bit);
  }
  ClearPendingBit(0, bit);
  UnlockPending(&old);
  UNLOCK(&s->machines_lock);
}

// A thread is gone, and what was pending for it alone goes with it.
void ForgetPendingSignals(struct Machine *m) {
  sigset_t old;
  struct Pending **link;
  LockPending(&old);
  for (link = &g_pending.first; *link;) {
    if ((*link)->to == m) {
      ReleasePending(link);
    } else {
      link = &(*link)->next;
    }
  }
  m->signals = 0;
  if (g_pending.leader == m) g_pending.leader = 0;
  UnlockPending(&old);
}

// A fork child starts with no pending signals. It is alone, and the lock may
// have been held by a thread that exists only in the parent.
void ClearPendingSignals(struct Machine *m) {
  sigset_t all, old;
  sigfillset(&all);
  pthread_sigmask(SIG_SETMASK, &all, &old);
  g_pending.first = 0;
  g_pending.spare = 0;
  g_pending.used = 0;
  g_pending.leader = m;
  m->signals = 0;
  atomic_store_explicit(&g_sigshared, 0, memory_order_release);
  UnlockPending(&old);
}

// execve keeps the caller's signal mask and what is pending for it. The
// process's own set needs nothing.
void InheritSignals(struct Machine *m, struct Machine *old) {
  sigset_t was;
  struct Pending *p;
  LockPending(&was);
  for (p = g_pending.first; p; p = p->next) {
    if (p->to == old) p->to = m;
  }
  m->signals = old->signals;
  old->signals = 0;
  UnlockPending(&was);
  m->sigmask = old->sigmask;
  CheckUnmasked(m);
}

u64 SharedPendingSignals(void) {
  return atomic_load_explicit(&g_sigshared, memory_order_acquire);
}

// The process's pending signals that this thread is to take: those it does not
// block, less those the leader takes.
static u64 SharedDueSignals(struct Machine *m) {
  u64 due;
  sigset_t old;
  if ((due = SharedPendingSignals() & ~m->sigmask)) {
    LockPending(&old);
    if (g_pending.leader && g_pending.leader != m) {
      due &= g_pending.leader->sigmask;
    }
    UnlockPending(&old);
  }
  return due;
}

// The signals this thread would take now, from its own set and the process's.
u64 DueSignals(struct Machine *m) {
  return (m->signals & ~m->sigmask) | SharedDueSignals(m);
}

// The thread whose id is the process's.
void SetSignalLeader(struct Machine *m) {
  sigset_t old;
  LockPending(&old);
  g_pending.leader = m;
  UnlockPending(&old);
}

// Takes the lowest process-directed pending signal in mask; 0 if none.
int TakeSharedSignal(u64 mask, struct SigInfo *si) {
  int sig;
  u64 bits;
  while ((bits = SharedPendingSignals() & mask)) {
    sig = bsf(bits) + 1;
    if (TakeSignal(0, sig, si)) return sig;
  }
  return 0;
}

int EnqueueSignal(struct Machine *m, int sig, const struct SigInfo *si) {
  if (!m || !(1 <= sig && sig <= 64)) return 0;
  if (QueueSignal(m, sig, si) == -1) return -1;
  if ((m->signals & ~m->sigmask)) {
    atomic_store_explicit(&m->attention, true, memory_order_seq_cst);
  }
  SignalfdNotify(sig);  // firebox#7KG
  return 0;
}

// Async-signal-safe: called from the host signal handler. The thread it
// interrupted takes the signal, or finds one that will.
int EnqueueProcessSignal(struct Machine *m, int sig, const struct SigInfo *si) {
  if (!(1 <= sig && sig <= 64)) return 0;
  if (QueueSignal(0, sig, si) == -1) return -1;
  if (m) atomic_store_explicit(&m->attention, true, memory_order_seq_cst);
  SignalfdNotify(sig);
  return 0;
}

// Wakes, for each of the process's pending signals in `want`, one thread that
// does not block it, the way tkill wakes it: the leader if it can take it, as
// Linux's complete_signal does. The caller holds machines_lock.
void WakeForSharedSignals(struct System *s, struct Machine *except, u64 want) {
#ifdef HAVE_THREADS
  u64 mine;
  int leader;
  struct Dll *e;
  struct Machine *m;
  for (leader = 1; leader >= 0; --leader) {
    for (e = dll_first(s->machines); e && want; e = dll_next(s->machines, e)) {
      m = MACHINE_CONTAINER(e);
      if (m == except || leader != (m->tid == s->pid)) continue;
      if (!(mine = want & ~m->sigmask)) continue;
      atomic_store_explicit(&m->attention, true, memory_order_seq_cst);
      pthread_kill(m->thread, SIGSYS);
      want &= ~mine;
    }
  }
#endif
}

// Sees to it that the process's pending signals reach a thread that does not
// block them: this one, else another. Not async-signal-safe.
void RouteSharedSignals(struct Machine *m) {
  u64 want, mine;
  if (!(want = SharedPendingSignals())) return;
  if ((mine = SharedDueSignals(m))) {
    atomic_store_explicit(&m->attention, true, memory_order_seq_cst);
    want &= ~mine;
  }
  if (!want) return;
  LOCK(&m->system->machines_lock);
  WakeForSharedSignals(m->system, m, want);
  UNLOCK(&m->system->machines_lock);
}

// The flag goes down before the look, and up again if there was something, so
// the next look finds what is left. Lowering it after finding nothing lost a
// signal queued in between: a thread that makes no system calls did not run
// its handler until another signal came (firebox#TC6).
void CheckForSignals(struct Machine *m) {
  int sig;
  atomic_store_explicit(&m->attention, false, memory_order_seq_cst);
  atomic_thread_fence(memory_order_seq_cst);
  RouteSharedSignals(m);
  if (atomic_load_explicit(&m->killed, memory_order_acquire)) {
    SysExit(m, 0);
#ifndef DISABLE_JIT
  } else if (m->selfmodifying) {
    FlushSmcQueue(m);
    m->selfmodifying = false;
    atomic_store_explicit(&m->attention, true, memory_order_release);
#endif
  } else if (DueSignals(m)) {
    atomic_store_explicit(&m->attention, true, memory_order_release);
    if ((sig = ConsumeSignal(m, 0))) {
      TerminateSignal(m, sig, 0);
    }
  }
}
