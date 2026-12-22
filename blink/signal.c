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
  DeliverSignalInfo(m, sig, code, 0, 0, 0);
}

// delivers a signal that was pending, with the siginfo its sender's record
// gives (firebox#QBB)
void DeliverPendingSignal(struct Machine *m, int sig) {
  int code, pid, uid, status;
  GetSignalSender(sig, &code, &pid, &uid, &status);
  DeliverSignalInfo(m, sig, code, pid, uid, status);
}

void DeliverSignalInfo(struct Machine *m, int sig, int code, int pid, int uid,
                       int status) {
  struct OsAction *hand = &m->system->hands[sig - 1];
  m->system->abi->deliver(m, sig, code, pid, uid, status);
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

static int ConsumeSignalImpl(struct Machine *m, int *delivered) {
  int sig;
  i64 handler;
  u64 signals;
  if (delivered) *delivered = 0;
  // look for a pending signal that isn't currently masked
  while ((signals = m->signals & ~m->sigmask)) {
    sig = NextSignal(signals);
    handler = m->system->hands[sig - 1].handler;
    if (m->claiming && handler != SIG_DFL_LINUX && handler != SIG_IGN_LINUX) {
      // a blocking call asks whether a handler is due, and leaves it pending
      if (delivered) *delivered = sig;
      return 0;
    }
    m->signals &= ~((u64)1 << (sig - 1));
    if (handler == SIG_DFL_LINUX) {
      if (IsSignalIgnoredByDefault(sig) || IsDiscardedByInit(m->system, sig)) {
        SYS_LOGF("ignoring %s", DescribeSignal(sig));
        DropSignalSender(sig);
        return 0;
      } else {
        SIG_LOGF("default action is to terminate upon signal %s",
                 DescribeSignal(sig));
        return sig;
      }
    } else if (handler == SIG_IGN_LINUX) {
      SYS_LOGF("explicitly ignoring %s", DescribeSignal(sig));
      DropSignalSender(sig);
      return 0;
    }
    if (delivered) {
      *delivered = sig;
    }
    DeliverPendingSignal(m, sig);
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
  return rc;
}

// A call's temporary mask is over: a signal only it was blocking is due now,
// whether it waits for this thread or for the process.
void CheckUnmasked(struct Machine *m) {
  if ((m->signals | SharedPendingSignals()) & ~m->sigmask) {
    atomic_store_explicit(&m->attention, true, memory_order_seq_cst);
  }
}

void EnqueueSignal(struct Machine *m, int sig) {
  if (m && (1 <= sig && sig <= 64)) {
    m->signals |= (u64)1 << (sig - 1);
    if ((m->signals & ~m->sigmask)) {
      atomic_store_explicit(&m->attention, true, memory_order_release);
    }
    SignalfdNotify(sig);  // firebox#7KG
  }
}

// firebox#MQ8: process-directed signals no thread has taken yet: Linux's
// shared pending set. A signal from outside (a child's SIGCHLD, another
// process's kill) reaches whichever host thread the host picks, and that guest
// thread may block it while another guest thread waits for it, as Bun's
// waiter thread waits for SIGCHLD while every other thread blocks it. Before,
// Blink queued the signal on the interrupted thread regardless, where it sat
// until that thread unblocked it, often never: Claude Code noticed its Bash
// tool's exit minutes late, or not at all. Now it is parked here and handed,
// outside signal context, to a thread that does not block it, or kept until
// one unblocks it.
static _Atomic(u64) g_sigshared;

// Async-signal-safe: called from the host signal handler.
void EnqueueProcessSignal(struct Machine *m, int sig) {
  u64 bit;
  if (!(1 <= sig && sig <= 64)) return;
  bit = (u64)1 << (sig - 1);
  if (m && !(m->sigmask & bit)) {
    EnqueueSignal(m, sig);
    return;
  }
  atomic_fetch_or_explicit(&g_sigshared, bit, memory_order_acq_rel);
  if (m) atomic_store_explicit(&m->attention, true, memory_order_release);
  SignalfdNotify(sig);
}

// Discards sig from every thread's pending set and the process's. The
// caller holds sig_lock.
void DropPendingSignal(struct System *s, int sig) {
  struct Dll *e;
  u64 bit = (u64)1 << (sig - 1);
  LOCK(&s->machines_lock);
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    MACHINE_CONTAINER(e)->signals &= ~bit;
  }
  UNLOCK(&s->machines_lock);
  atomic_fetch_and_explicit(&g_sigshared, ~bit, memory_order_acq_rel);
  DropSignalSender(sig);
}

u64 SharedPendingSignals(void) {
  return atomic_load_explicit(&g_sigshared, memory_order_acquire);
}

// Takes the lowest shared pending signal in mask; 0 if none.
int TakeSharedSignal(u64 mask) {
  u64 bits, bit;
  while ((bits = atomic_load_explicit(&g_sigshared, memory_order_acquire) &
                 mask)) {
    bit = bits & -bits;
    if (atomic_fetch_and_explicit(&g_sigshared, ~bit, memory_order_acq_rel) &
        bit) {
      return bsf(bit) + 1;
    }
  }
  return 0;
}

// A fork child starts with no pending signals.
void ClearSharedSignals(void) {
  atomic_store_explicit(&g_sigshared, 0, memory_order_release);
}

static void TakeInto(struct Machine *m, u64 want) {
  u64 got;
  int sig;
  got = atomic_fetch_and_explicit(&g_sigshared, ~want, memory_order_acq_rel) &
        want;
  while (got) {
    sig = bsf(got) + 1;
    got &= got - 1;
    EnqueueSignal(m, sig);
  }
}

// Hands the shared pending signals to threads that do not block them: this
// one first, then any other, which is woken the way tkill wakes it. Not
// async-signal-safe (takes machines_lock).
void RouteSharedSignals(struct Machine *m) {
  u64 want;
  struct Dll *e;
  struct Machine *m2;
  if (!atomic_load_explicit(&g_sigshared, memory_order_acquire)) return;
  if ((want = atomic_load_explicit(&g_sigshared, memory_order_acquire) &
              ~m->sigmask)) {
    TakeInto(m, want);
  }
  if (!atomic_load_explicit(&g_sigshared, memory_order_acquire)) return;
#ifdef HAVE_THREADS
  LOCK(&m->system->machines_lock);
  for (e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    m2 = MACHINE_CONTAINER(e);
    if (m2 == m) continue;
    if ((want = atomic_load_explicit(&g_sigshared, memory_order_acquire) &
                ~m2->sigmask)) {
      TakeInto(m2, want);
      pthread_kill(m2->thread, SIGSYS);
    }
  }
  UNLOCK(&m->system->machines_lock);
#endif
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
  } else if (m->signals & ~m->sigmask) {
    atomic_store_explicit(&m->attention, true, memory_order_release);
    if ((sig = ConsumeSignal(m, 0))) {
      TerminateSignal(m, sig, 0);
    }
  }
}
