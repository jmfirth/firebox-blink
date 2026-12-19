/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╚─────────────────────────────────────────────────────────────────────────────*/
/* firebox#7KG: the Linux event descriptors an x86-64 event loop needs.
 *
 *   eventfd2, eventfd               forwarded to the host's eventfd
 *   timerfd_create/settime/gettime  forwarded to the host's timerfd
 *   signalfd4, signalfd             implemented here, over Blink's own
 *                                   per-thread pending-signal sets
 *   epoll_ctl / epoll_wait data     kept here (see EpollRemember)
 *
 * Flags are applied by Blink, not handed to the host: the guest speaks Linux
 * numbering, and Blink's own fd table must agree with the host about
 * O_CLOEXEC and O_NONBLOCK, the same way SysPipe2 does it without pipe2.
 *
 * signalfd cannot be forwarded. Blink, not the host, owns the guest's signal
 * mask and its pending set (Machine::signals), so only Blink can say which
 * signals a signalfd may dequeue. A signalfd here is a host eventfd used as a
 * readiness carrier: it is made readable whenever a watched signal becomes
 * pending (SignalfdNotify, called from EnqueueSignal) and drained once no
 * watched signal is pending, so poll/select/epoll work on it unchanged. A read
 * takes the signals out of the pending set, so a signal accepted through a
 * signalfd is consumed and never also delivered. While any signalfd watches a
 * signal whose guest disposition is SIG_DFL, the host disposition is Blink's
 * handler, so the signal lands in the pending set instead of taking the host
 * default action (SyncHostSignal). */
#include "blink/fdevent.h"
#include "blink/osmemory.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/bitscan.h"
#include "blink/endian.h"
#include "blink/errno.h"
#include "blink/fds.h"
#include "blink/linux.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/signal.h"
#include "blink/macros.h"
#include "blink/syscall.h"
#include "blink/thread.h"
#include "blink/vfs.h"

#ifdef HAVE_EVENTFD
#include <sys/eventfd.h>
#endif
#ifdef HAVE_TIMERFD
#include <sys/timerfd.h>
#endif

#define EFD_SEMAPHORE_LINUX 1
#define TFD_TIMER_ABSTIME_LINUX 1
#define TFD_TIMER_CANCEL_ON_SET_LINUX 2

static pthread_mutex_t_ g_fdevent_lock = PTHREAD_MUTEX_INITIALIZER_;

#if defined(HAVE_EVENTFD) || defined(HAVE_TIMERFD)

// Marks a freshly created descriptor the way the guest asked, then enters it
// into Blink's fd table. Takes ownership of `fildes`.
static int InstallEventFd(struct Machine *m, int fildes, int lflags,
                          const struct FdCb *cb) {
  int lim, oflags = 0;
  struct Fd *fd;
  if (fildes == -1) return -1;
  if (!(lim = GetFileDescriptorLimit(m->system)) || fildes >= lim) {
    VfsClose(fildes);
    return emfile();
  }
  if (lflags & O_CLOEXEC_LINUX) {
    oflags |= O_CLOEXEC;
    if (VfsFcntl(fildes, F_SETFD, FD_CLOEXEC) == -1) goto Fail;
  }
  if (lflags & O_NDELAY_LINUX) {
    oflags |= O_NDELAY;
    if (VfsFcntl(fildes, F_SETFL, O_NDELAY) == -1) goto Fail;
  }
  LOCK(&m->system->fds.lock);
  unassert(fd = AddFd(&m->system->fds, fildes, O_RDWR | oflags));
  if (cb) fd->cb = cb;
  UNLOCK(&m->system->fds.lock);
  return fildes;
Fail : {
  int e = errno;
  VfsClose(fildes);
  errno = e;
  return -1;
}
}

#endif /* HAVE_EVENTFD || HAVE_TIMERFD */

////////////////////////////////////////////////////////////////////////////////
// eventfd

#ifdef HAVE_EVENTFD

/* An eventfd moves exactly 8 bytes, and Linux checks the buffer before it
 * looks at the counter: a read or write of fewer than 8 bytes is EINVAL, and
 * so is writing 0xffffffffffffffff. The host's eventfd checks neither (it
 * answers a short read with EAGAIN and accepts the short or maximal write),
 * and in semaphore mode it decrements by one but returns the whole counter
 * instead of 1. Blink applies Linux's rules before and after the host call.
 * firebox#7KG; the host's own eventfd is tracked in the substrate ticket. */

static size_t IovLen(const struct iovec *iov, int n) {
  size_t k = 0;
  while (n-- > 0) k += iov++->iov_len;
  return k;
}

static ssize_t EventfdRead(int fildes, const struct iovec *iov, int n,
                           bool semaphore) {
  u64 v;
  int i;
  size_t k, off;
  ssize_t rc;
  if (IovLen(iov, n) < 8) return einval();
  if ((rc = read(fildes, &v, 8)) != 8) return rc == -1 ? -1 : einval();
  if (semaphore) v = 1;
  for (off = i = 0; i < n && off < 8; ++i) {
    k = MIN(iov[i].iov_len, 8 - off);
    memcpy(iov[i].iov_base, (u8 *)&v + off, k);
    off += k;
  }
  return 8;
}

static ssize_t EventfdReadv(int fildes, const struct iovec *iov, int n) {
  return EventfdRead(fildes, iov, n, false);
}

static ssize_t EventfdSemReadv(int fildes, const struct iovec *iov, int n) {
  return EventfdRead(fildes, iov, n, true);
}

static ssize_t EventfdWritev(int fildes, const struct iovec *iov, int n) {
  u64 v;
  int i;
  size_t k, off;
  if (IovLen(iov, n) < 8) return einval();
  for (off = i = 0; i < n && off < 8; ++i) {
    k = MIN(iov[i].iov_len, 8 - off);
    memcpy((u8 *)&v + off, iov[i].iov_base, k);
    off += k;
  }
  if (v == 0xffffffffffffffffull) return einval();
  return write(fildes, &v, 8);
}

static const struct FdCb *GetEventfdFdCb(bool semaphore) {
  static struct FdCb cb[2];
  LOCK(&g_fdevent_lock);
  if (!cb[semaphore].close) {
    cb[semaphore] = kFdCbHost;
    cb[semaphore].readv = semaphore ? EventfdSemReadv : EventfdReadv;
    cb[semaphore].writev = EventfdWritev;
  }
  UNLOCK(&g_fdevent_lock);
  return &cb[semaphore];
}

i32 SysEventfd2(struct Machine *m, u32 count, i32 flags) {
  bool semaphore;
  if (flags & ~(EFD_SEMAPHORE_LINUX | O_CLOEXEC_LINUX | O_NDELAY_LINUX)) {
    return einval();
  }
  semaphore = !!(flags & EFD_SEMAPHORE_LINUX);
  return InstallEventFd(m, eventfd(count, semaphore ? EFD_SEMAPHORE : 0),
                        flags, GetEventfdFdCb(semaphore));
}

i32 SysEventfd(struct Machine *m, u32 count) {
  return SysEventfd2(m, count, 0);
}

#endif /* HAVE_EVENTFD */

////////////////////////////////////////////////////////////////////////////////
// timerfd

#ifdef HAVE_TIMERFD

static void LoadItimerspec(struct itimerspec *its, const u8 *p) {
  its->it_interval.tv_sec = Read64(p + 0);
  its->it_interval.tv_nsec = Read64(p + 8);
  its->it_value.tv_sec = Read64(p + 16);
  its->it_value.tv_nsec = Read64(p + 24);
}

static void StoreItimerspec(u8 *p, const struct itimerspec *its) {
  Write64(p + 0, its->it_interval.tv_sec);
  Write64(p + 8, its->it_interval.tv_nsec);
  Write64(p + 16, its->it_value.tv_sec);
  Write64(p + 24, its->it_value.tv_nsec);
}

i32 SysTimerfdCreate(struct Machine *m, i32 clockid, i32 flags) {
  if (flags & ~(O_CLOEXEC_LINUX | O_NDELAY_LINUX)) return einval();
  // The host's timerfd takes Linux clock numbering and validates it; the
  // clocks it lacks fail there with EINVAL, as an unsupported clock does.
  return InstallEventFd(m, timerfd_create(clockid, 0), flags, 0);
}

i32 SysTimerfdSettime(struct Machine *m, i32 fildes, i32 flags, i64 newaddr,
                      i64 oldaddr) {
  int rc;
  const u8 *p;
  u8 buf[32];
  struct itimerspec neu, old;
  if (flags & ~(TFD_TIMER_ABSTIME_LINUX | TFD_TIMER_CANCEL_ON_SET_LINUX)) {
    return einval();
  }
  if (!(p = (const u8 *)OsRead(m, newaddr, 32))) return -1;
  LoadItimerspec(&neu, p);
  if (oldaddr && !OsValid(m, oldaddr, 32, PROT_WRITE)) return efault();
  if ((rc = timerfd_settime(fildes,
                            (flags & TFD_TIMER_ABSTIME_LINUX ? TFD_TIMER_ABSTIME
                                                             : 0) |
                                (flags & TFD_TIMER_CANCEL_ON_SET_LINUX
                                     ? TFD_TIMER_CANCEL_ON_SET
                                     : 0),
                            &neu, oldaddr ? &old : 0)) != -1 &&
      oldaddr) {
    StoreItimerspec(buf, &old);
    unassert(!OsCopyOut(m, oldaddr, buf, 32));
  }
  return rc;
}

i32 SysTimerfdGettime(struct Machine *m, i32 fildes, i64 curaddr) {
  int rc;
  u8 buf[32];
  struct itimerspec cur;
  if (!OsValid(m, curaddr, 32, PROT_WRITE)) return efault();
  if ((rc = timerfd_gettime(fildes, &cur)) != -1) {
    StoreItimerspec(buf, &cur);
    unassert(!OsCopyOut(m, curaddr, buf, 32));
  }
  return rc;
}

#endif /* HAVE_TIMERFD */

////////////////////////////////////////////////////////////////////////////////
// signal senders

// Who sent each pending signal, for the siginfo a handler, sigtimedwait or
// signalfd read reports (si_code, si_pid, si_uid, si_status). Blink keeps one
// pending bit per signal, not a queue, so one record per signal number is the
// most it can report. Blink records the kill, tkill and raise it performs
// itself (exact, and kept: "own"); the host's handler records everything else
// from the host's siginfo (firebox#QBB: a kill() from another process is
// SI_USER with that process's pid and uid, not SI_KERNEL). Taking a signal
// takes its record; a signal with none is SI_KERNEL, as Linux reports a
// signal the kernel raised.
static struct {
  _Atomic(int) code, pid, uid, status;
} g_sigsender[64];
static _Atomic(u64) g_sigfresh;  // the record describes the pending signal
static _Atomic(u64) g_sigown;    // Blink wrote it; the host's must not replace it

static void StoreSignalSender(int sig, int code, int pid, int uid,
                              int status) {
  atomic_store(&g_sigsender[sig - 1].code, code);
  atomic_store(&g_sigsender[sig - 1].pid, pid);
  atomic_store(&g_sigsender[sig - 1].uid, uid);
  atomic_store(&g_sigsender[sig - 1].status, status);
  atomic_fetch_or(&g_sigfresh, (u64)1 << (sig - 1));
}

void RecordSignalSender(int sig, int code, int pid, int uid, int status) {
  if (1 <= sig && sig <= 64) {
    StoreSignalSender(sig, code, pid, uid, status);
    atomic_fetch_or(&g_sigown, (u64)1 << (sig - 1));
  }
}

void RecordHostSignalSender(int sig, int code, int pid, int uid, int status) {
  if (1 <= sig && sig <= 64 &&
      !(atomic_load(&g_sigown) & ((u64)1 << (sig - 1)))) {
    StoreSignalSender(sig, code, pid, uid, status);
  }
}

void GetSignalSender(int sig, int *code, int *pid, int *uid, int *status) {
  u64 bit;
  *code = SI_KERNEL_LINUX;
  *pid = *uid = *status = 0;
  if (1 <= sig && sig <= 64) {
    bit = (u64)1 << (sig - 1);
    if (atomic_fetch_and(&g_sigfresh, ~bit) & bit) {
      *code = atomic_load(&g_sigsender[sig - 1].code);
      *pid = atomic_load(&g_sigsender[sig - 1].pid);
      *uid = atomic_load(&g_sigsender[sig - 1].uid);
      *status = atomic_load(&g_sigsender[sig - 1].status);
    }
    atomic_fetch_and(&g_sigown, ~bit);
  }
}

void DropSignalSender(int sig) {
  int code, pid, uid, status;
  GetSignalSender(sig, &code, &pid, &uid, &status);
}

////////////////////////////////////////////////////////////////////////////////
// signalfd

#ifdef HAVE_EVENTFD

#define kMaxSignalfds 64  // signalfd objects alive at once
#define kMaxSfdAliases 8  // descriptors (dups) per signalfd object

static struct Signalfd {
  _Atomic(u64) mask;     // watched signals; 0 with wake == -1 is a free slot
  _Atomic(int) wake;     // a host descriptor of the readiness eventfd
  int fds[kMaxSfdAliases];  // every guest descriptor naming this object
} g_sfd[kMaxSignalfds] = {[0 ... kMaxSignalfds - 1] = {0, -1, {0}}};

static _Atomic(u64) g_watched;  // union of every live signalfd's mask

static void RecomputeWatched(void) {
  int i;
  u64 w = 0;
  for (i = 0; i < kMaxSignalfds; ++i) {
    if (atomic_load(&g_sfd[i].wake) != -1) w |= atomic_load(&g_sfd[i].mask);
  }
  atomic_store(&g_watched, w);
}

bool IsSignalWatchedBySignalfd(int sig) {
  return !!(atomic_load(&g_watched) & ((u64)1 << (sig - 1)));
}

static void Poke(int wake) {
  u64 one = 1;
  // async-signal-safe; an EAGAIN at the counter's ceiling is still readable
  (void)!write(wake, &one, sizeof(one));
}

static void Drain(int wake) {
  u64 n;
  int fl;
  // The carrier is blocking or not as the guest chose, and readiness cannot
  // decide whether a read would wait: the host's eventfd reports POLLIN once
  // after every change of its counter, the change to zero included. So the
  // read is made non-blocking for the drain instead.
  if ((fl = fcntl(wake, F_GETFL)) == -1) return;
  if (!(fl & O_NONBLOCK)) fcntl(wake, F_SETFL, fl | O_NONBLOCK);
  while (read(wake, &n, sizeof(n)) == sizeof(n)) {
  }
  if (!(fl & O_NONBLOCK)) fcntl(wake, F_SETFL, fl);
}

// Called whenever `sig` becomes pending for some guest thread, including from
// the host signal handler, so it takes no locks.
void SignalfdNotify(int sig) {
  int i, wake;
  u64 bit = (u64)1 << (sig - 1);
  if (!(atomic_load(&g_watched) & bit)) return;
  for (i = 0; i < kMaxSignalfds; ++i) {
    if ((wake = atomic_load(&g_sfd[i].wake)) != -1 &&
        (atomic_load(&g_sfd[i].mask) & bit)) {
      Poke(wake);
    }
  }
}

static int FindSignalfdLocked(int fildes) {
  int i, j;
  for (i = 0; i < kMaxSignalfds; ++i) {
    if (atomic_load(&g_sfd[i].wake) == -1) continue;
    for (j = 0; j < kMaxSfdAliases; ++j) {
      if (g_sfd[i].fds[j] == fildes + 1) return i;
    }
  }
  return -1;
}

// The pending signals of every thread of this process, under sig_lock.
static u64 PendingSignalsLocked(struct System *s) {
  u64 p = 0;
  struct Dll *e;
  LOCK(&s->machines_lock);
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    p |= MACHINE_CONTAINER(e)->signals;
  }
  UNLOCK(&s->machines_lock);
  return p | SharedPendingSignals();  // firebox#MQ8
}

// Takes the lowest watched pending signal out of the pending set, preferring
// the calling thread's own, as Linux prefers thread-directed signals.
static int DequeueSignalLocked(struct Machine *m, u64 mask) {
  int sig;
  u64 bits;
  struct Dll *e;
  struct Machine *m2;
  if ((bits = m->signals & mask)) {
    sig = bsf(bits) + 1;
    m->signals &= ~((u64)1 << (sig - 1));
    return sig;
  }
  if ((sig = TakeSharedSignal(mask))) return sig;  // firebox#MQ8
  LOCK(&m->system->machines_lock);
  for (e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    m2 = MACHINE_CONTAINER(e);
    if ((bits = m2->signals & mask)) {
      sig = bsf(bits) + 1;
      m2->signals &= ~((u64)1 << (sig - 1));
      UNLOCK(&m->system->machines_lock);
      return sig;
    }
  }
  UNLOCK(&m->system->machines_lock);
  return 0;
}

static void FillSiginfo(u8 si[128], int sig) {
  memset(si, 0, 128);
  Write32(si + 0, sig);                                         // ssi_signo
  Write32(si + 8, atomic_load(&g_sigsender[sig - 1].code));     // ssi_code
  Write32(si + 12, atomic_load(&g_sigsender[sig - 1].pid));     // ssi_pid
  Write32(si + 16, atomic_load(&g_sigsender[sig - 1].uid));     // ssi_uid
  Write32(si + 40, atomic_load(&g_sigsender[sig - 1].status));  // ssi_status
}

static ssize_t SignalfdReadv(int fildes, const struct iovec *iov, int iovlen) {
  u8 *buf;
  u64 mask;
  int i, slot, wake, sig, fl;
  size_t want, got, off, k;
  struct pollfd pfd;
  struct Machine *m = g_machine;
  for (want = i = 0; i < iovlen; ++i) want += iov[i].iov_len;
  if (want < 128) return einval();
  want = want / 128 * 128;
  if (!(buf = (u8 *)malloc(want))) return enomem();
  for (;;) {
    LOCK(&g_fdevent_lock);
    slot = FindSignalfdLocked(fildes);
    mask = slot != -1 ? atomic_load(&g_sfd[slot].mask) : 0;
    wake = slot != -1 ? atomic_load(&g_sfd[slot].wake) : -1;
    UNLOCK(&g_fdevent_lock);
    if (slot == -1) {
      free(buf);
      return ebadf();
    }
    got = 0;
    LOCK(&m->system->sig_lock);
    while (got < want && (sig = DequeueSignalLocked(m, mask))) {
      FillSiginfo(buf + got, sig);
      got += 128;
    }
    // readiness follows the pending set: clear it when nothing watched is
    // left, and re-arm it if a signal raced in after the drain
    Drain(wake);
    if (PendingSignalsLocked(m->system) & mask) Poke(wake);
    UNLOCK(&m->system->sig_lock);
    if (got) break;
    if ((fl = VfsFcntl(fildes, F_GETFL)) != -1 && (fl & O_NDELAY)) {
      free(buf);
      return eagain();
    }
    pfd.fd = fildes;
    pfd.events = POLLIN;
    if (VfsPoll(&pfd, 1, -1) == -1) {
      // EINTR goes back to the caller's RESTARTABLE loop, which delivers
      // the signal or restarts the read
      int e = errno;
      free(buf);
      errno = e;
      return -1;
    }
  }
  for (off = i = 0; i < iovlen && off < got; ++i) {
    k = MIN(iov[i].iov_len, got - off);
    memcpy(iov[i].iov_base, buf + off, k);
    off += k;
  }
  free(buf);
  return got;
}

static ssize_t SignalfdWritev(int fildes, const struct iovec *iov, int n) {
  return einval();
}

/* poll and select ask Blink, not the carrier: a signalfd is readable exactly
 * while a signal it watches is pending, which Blink knows. The carrier's own
 * poll cannot say so, because the host's eventfd reports readiness once per
 * change of its counter rather than while it is non-zero (the epoll path is
 * level-triggered and correct, so epoll on a signalfd keeps using the
 * carrier). Blink's poll and select call this per descriptor with a zero
 * timeout; another caller that waits gets the carrier's wait. */
static int SignalfdPoll(struct pollfd *fds, nfds_t nfds, int timeout) {
  int slot, rc = 0;
  u64 mask, pending;
  nfds_t i;
  struct Machine *m = g_machine;
  if (!m) return VfsPoll(fds, nfds, timeout);
  LOCK(&m->system->sig_lock);
  pending = PendingSignalsLocked(m->system);
  UNLOCK(&m->system->sig_lock);
  for (i = 0; i < nfds; ++i) {
    LOCK(&g_fdevent_lock);
    slot = FindSignalfdLocked(fds[i].fd);
    mask = slot != -1 ? atomic_load(&g_sfd[slot].mask) : 0;
    UNLOCK(&g_fdevent_lock);
    if (slot == -1) {
      fds[i].revents = POLLNVAL;
    } else if ((fds[i].events & POLLIN) && (pending & mask)) {
      fds[i].revents = POLLIN;
    } else {
      fds[i].revents = 0;
    }
    rc += !!fds[i].revents;
  }
  if (!rc && timeout) return VfsPoll(fds, nfds, timeout);
  return rc;
}

static void SyncWatched(struct System *s, u64 changed) {
  int sig;
  RecomputeWatched();
  if (!s) return;
  LOCK(&s->sig_lock);
  for (sig = 1; sig <= 64; ++sig) {
    if (changed & ((u64)1 << (sig - 1))) SyncHostSignal(s, sig);
  }
  UNLOCK(&s->sig_lock);
}

static int SignalfdClose(int fildes) {
  int i, slot;
  u64 changed = 0;
  bool last = true;
  LOCK(&g_fdevent_lock);
  if ((slot = FindSignalfdLocked(fildes)) != -1) {
    for (i = 0; i < kMaxSfdAliases; ++i) {
      if (g_sfd[slot].fds[i] == fildes + 1) {
        g_sfd[slot].fds[i] = 0;
      } else if (g_sfd[slot].fds[i]) {
        last = false;
        atomic_store(&g_sfd[slot].wake, g_sfd[slot].fds[i] - 1);
      }
    }
    if (last) {
      changed = atomic_load(&g_sfd[slot].mask);
      atomic_store(&g_sfd[slot].wake, -1);
      atomic_store(&g_sfd[slot].mask, 0);
    }
  }
  UNLOCK(&g_fdevent_lock);
  if (changed) SyncWatched(g_machine ? g_machine->system : 0, changed);
  return VfsClose(fildes);
}

static void SignalfdDup(int oldfildes, int newfildes) {
  int i, slot;
  LOCK(&g_fdevent_lock);
  if ((slot = FindSignalfdLocked(oldfildes)) != -1) {
    for (i = 0; i < kMaxSfdAliases; ++i) {
      if (!g_sfd[slot].fds[i]) {
        g_sfd[slot].fds[i] = newfildes + 1;
        break;
      }
    }
    // past kMaxSfdAliases the duplicate reads as a bad descriptor rather
    // than as some other signalfd
  }
  UNLOCK(&g_fdevent_lock);
}

static const struct FdCb *GetSignalfdFdCb(void) {
  static struct FdCb cb;
  LOCK(&g_fdevent_lock);
  if (!cb.close) {
    cb = kFdCbHost;
    cb.close = SignalfdClose;
    cb.readv = SignalfdReadv;
    cb.writev = SignalfdWritev;
    cb.dup = SignalfdDup;
    cb.poll = SignalfdPoll;
  }
  UNLOCK(&g_fdevent_lock);
  return &cb;
}

static u64 LoadSigmask(struct Machine *m, i64 maskaddr, u64 masksize,
                       bool *ok) {
  const u8 *p;
  *ok = false;
  if (masksize != 8) {
    einval();
    return 0;
  }
  if (!(p = (const u8 *)OsRead(m, maskaddr, 8))) return 0;
  *ok = true;
  // SIGKILL and SIGSTOP are silently dropped, as Linux does
  return Read64(p) & ~((u64)1 << (SIGKILL_LINUX - 1) |
                       (u64)1 << (SIGSTOP_LINUX - 1));
}

i32 SysSignalfd4(struct Machine *m, i32 fildes, i64 maskaddr, u64 masksize,
                 i32 flags) {
  bool ok;
  int i, rc, slot;
  u64 mask, old;
  struct Fd *fd;
  if (flags & ~(O_CLOEXEC_LINUX | O_NDELAY_LINUX)) return einval();
  mask = LoadSigmask(m, maskaddr, masksize, &ok);
  if (!ok) return -1;
  if (fildes != -1) {
    // retarget an existing signalfd; anything else is EINVAL
    LOCK(&m->system->fds.lock);
    fd = GetFd(&m->system->fds, fildes);
    UNLOCK(&m->system->fds.lock);
    if (!fd) return -1;
    LOCK(&g_fdevent_lock);
    if ((slot = FindSignalfdLocked(fildes)) == -1) {
      UNLOCK(&g_fdevent_lock);
      return einval();
    }
    old = atomic_exchange(&g_sfd[slot].mask, mask);
    UNLOCK(&g_fdevent_lock);
    SyncWatched(m->system, old ^ mask);
    LOCK(&m->system->sig_lock);
    if (PendingSignalsLocked(m->system) & mask) {
      Poke(atomic_load(&g_sfd[slot].wake));
    }
    UNLOCK(&m->system->sig_lock);
    return fildes;
  }
  LOCK(&g_fdevent_lock);
  for (slot = 0; slot < kMaxSignalfds; ++slot) {
    if (atomic_load(&g_sfd[slot].wake) == -1 && !g_sfd[slot].fds[0]) break;
  }
  if (slot == kMaxSignalfds) {
    UNLOCK(&g_fdevent_lock);
    return emfile();
  }
  g_sfd[slot].fds[0] = -1;  // reserved until the descriptor exists
  UNLOCK(&g_fdevent_lock);
  rc = InstallEventFd(m, eventfd(0, 0), flags, GetSignalfdFdCb());
  LOCK(&g_fdevent_lock);
  if (rc == -1) {
    g_sfd[slot].fds[0] = 0;
    UNLOCK(&g_fdevent_lock);
    return -1;
  }
  for (i = 0; i < kMaxSfdAliases; ++i) g_sfd[slot].fds[i] = 0;
  g_sfd[slot].fds[0] = rc + 1;
  atomic_store(&g_sfd[slot].mask, mask);
  atomic_store(&g_sfd[slot].wake, rc);
  UNLOCK(&g_fdevent_lock);
  SyncWatched(m->system, mask);
  LOCK(&m->system->sig_lock);
  if (PendingSignalsLocked(m->system) & mask) Poke(rc);
  UNLOCK(&m->system->sig_lock);
  return rc;
}

i32 SysSignalfd(struct Machine *m, i32 fildes, i64 maskaddr, u64 masksize) {
  return SysSignalfd4(m, fildes, maskaddr, masksize, 0);
}

#else /* !HAVE_EVENTFD */

bool IsSignalWatchedBySignalfd(int sig) {
  return false;
}
void SignalfdNotify(int sig) {
}

#endif /* HAVE_EVENTFD */

////////////////////////////////////////////////////////////////////////////////
// epoll data

#ifdef HAVE_EPOLL_PWAIT1

/* The guest's epoll_data is opaque to the kernel: epoll_wait returns exactly
 * the 64 bits epoll_ctl was given. Blink does not hand those bits to the host.
 * It registers the target descriptor number as the host's data, which every
 * libc returns intact (the wasix-libc legacy family decodes epoll_data by
 * guessing the union member, and at wasm32 keeps only 32 bits of it, #3GK),
 * and keeps the guest's bits here, keyed by (epoll instance, descriptor). An
 * epoll instance is named by every descriptor that dups it. */

struct EpollEntry {
  int inst;  // 0 empty, -1 deleted, else the epoll instance
  int fd;
  u64 data;
};

static struct {
  struct EpollEntry *p;
  size_t used, cap;  // non-empty slots (live or deleted), table size (2^k)
  int *alias;        // epoll descriptor -> instance, 0 for none
  size_t nalias;
  int next_inst;
} g_ep;

static size_t EpollSlot(int inst, int fd, size_t cap) {
  u64 h = ((u64)(u32)inst << 32 | (u32)fd) * 0x9e3779b97f4a7c15ull;
  return (h >> 17) & (cap - 1);
}

static struct EpollEntry *EpollFindLocked(int inst, int fd) {
  size_t i;
  if (inst <= 0 || !g_ep.cap) return 0;
  for (i = EpollSlot(inst, fd, g_ep.cap);; i = (i + 1) & (g_ep.cap - 1)) {
    if (!g_ep.p[i].inst) return 0;
    if (g_ep.p[i].inst == inst && g_ep.p[i].fd == fd) return g_ep.p + i;
  }
}

// Rehashes the live entries into a table at most half full after one more
// insertion, dropping deleted slots.
static bool EpollRehashLocked(void) {
  size_t i, j, live, cap;
  struct EpollEntry *p;
  for (live = i = 0; i < g_ep.cap; ++i) live += g_ep.p[i].inst > 0;
  for (cap = 64; cap < (live + 1) * 4; cap *= 2) {
  }
  if (!(p = (struct EpollEntry *)calloc(cap, sizeof(*p)))) return false;
  for (i = 0; i < g_ep.cap; ++i) {
    if (g_ep.p[i].inst > 0) {
      for (j = EpollSlot(g_ep.p[i].inst, g_ep.p[i].fd, cap); p[j].inst;
           j = (j + 1) & (cap - 1)) {
      }
      p[j] = g_ep.p[i];
    }
  }
  free(g_ep.p);
  g_ep.p = p;
  g_ep.cap = cap;
  g_ep.used = live;
  return true;
}

static int EpollInstLocked(int epfd) {
  return 0 <= epfd && (size_t)epfd < g_ep.nalias ? g_ep.alias[epfd] : 0;
}

static bool EpollSetAliasLocked(int epfd, int inst) {
  int *p;
  size_t n;
  if (epfd < 0) return false;
  if ((size_t)epfd >= g_ep.nalias) {
    for (n = g_ep.nalias ? g_ep.nalias : 64; n <= (size_t)epfd; n *= 2) {
    }
    if (!(p = (int *)realloc(g_ep.alias, n * sizeof(*p)))) return false;
    memset(p + g_ep.nalias, 0, (n - g_ep.nalias) * sizeof(*p));
    g_ep.alias = p;
    g_ep.nalias = n;
  }
  g_ep.alias[epfd] = inst;
  return true;
}

// Names a new epoll descriptor; false only when memory is exhausted.
bool EpollAdopt(int epfd) {
  bool ok;
  LOCK(&g_fdevent_lock);
  ok = EpollSetAliasLocked(epfd, ++g_ep.next_inst);
  UNLOCK(&g_fdevent_lock);
  return ok;
}

// Records the guest's data for an EPOLL_CTL_ADD or EPOLL_CTL_MOD the host is
// about to be given, and reports what was recorded before, for EpollRestore.
// Returns false (ENOMEM) if it could not be recorded.
//
// firebox#CDX: recorded BEFORE the host sees the registration, and never
// erased by EPOLL_CTL_DEL. Another thread may be inside epoll_wait on the same
// instance: the host can report the descriptor as soon as it is registered,
// and can have harvested an event for it just before a DEL. Linux returns the
// stored data in both cases. Recording after the ADD, and erasing at the DEL,
// left EpollRecall nothing to find, and the guest got the descriptor number
// as its data (tokio dereferenced it: SIGSEGV under Codex). A deleted entry
// keeps its data until the descriptor is registered again or the instance
// closes, which costs one slot per (instance, descriptor) ever registered.
bool EpollRemember(int epfd, int fd, u64 data, bool *had, u64 *old) {
  int inst;
  bool ok = true;
  struct EpollEntry *e;
  *had = false;
  *old = 0;
  LOCK(&g_fdevent_lock);
  if ((inst = EpollInstLocked(epfd))) {
    e = EpollFindLocked(inst, fd);
    if (e) {
      *had = true;
      *old = e->data;
      e->data = data;
    } else if ((g_ep.used + 1) * 2 <= g_ep.cap || EpollRehashLocked()) {
      size_t i;
      for (i = EpollSlot(inst, fd, g_ep.cap); g_ep.p[i].inst > 0;
           i = (i + 1) & (g_ep.cap - 1)) {
      }
      if (!g_ep.p[i].inst) ++g_ep.used;
      g_ep.p[i].inst = inst;
      g_ep.p[i].fd = fd;
      g_ep.p[i].data = data;
    } else {
      ok = false;
    }
  }
  UNLOCK(&g_fdevent_lock);
  if (!ok) enomem();
  return ok;
}

// Undoes EpollRemember after the host refused the registration.
void EpollRestore(int epfd, int fd, bool had, u64 old) {
  struct EpollEntry *e;
  LOCK(&g_fdevent_lock);
  if ((e = EpollFindLocked(EpollInstLocked(epfd), fd))) {
    if (had) {
      e->data = old;
    } else {
      e->inst = -1;
    }
  }
  UNLOCK(&g_fdevent_lock);
}

// The guest's data for a host event whose data is the registered descriptor.
u64 EpollRecall(int epfd, int fd) {
  u64 data = fd;
  struct EpollEntry *e;
  LOCK(&g_fdevent_lock);
  if ((e = EpollFindLocked(EpollInstLocked(epfd), fd))) data = e->data;
  UNLOCK(&g_fdevent_lock);
  return data;
}

static int EpollClose(int fildes) {
  size_t i;
  int inst;
  bool last = true;
  LOCK(&g_fdevent_lock);
  if ((inst = EpollInstLocked(fildes))) {
    g_ep.alias[fildes] = 0;
    for (i = 0; i < g_ep.nalias; ++i) {
      if (g_ep.alias[i] == inst) last = false;
    }
    if (last) {
      for (i = 0; i < g_ep.cap; ++i) {
        if (g_ep.p[i].inst == inst) g_ep.p[i].inst = -1;
      }
    }
  }
  UNLOCK(&g_fdevent_lock);
  return VfsClose(fildes);
}

static void EpollDup(int oldfildes, int newfildes) {
  LOCK(&g_fdevent_lock);
  // on allocation failure the duplicate reports host data (the descriptor)
  (void)EpollSetAliasLocked(newfildes, EpollInstLocked(oldfildes));
  UNLOCK(&g_fdevent_lock);
}

const struct FdCb *GetEpollFdCb(void) {
  static struct FdCb cb;
  LOCK(&g_fdevent_lock);
  if (!cb.close) {
    cb = kFdCbHost;
    cb.close = EpollClose;
    cb.dup = EpollDup;
  }
  UNLOCK(&g_fdevent_lock);
  return &cb;
}

#endif /* HAVE_EPOLL_PWAIT1 */
