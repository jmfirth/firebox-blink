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
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/debug.h"
#include "blink/dll.h"
#include "blink/errno.h"
#include "blink/fdevent.h"
#include "blink/fds.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/osabi.h"
#include "blink/syscall.h"
#include "blink/thread.h"
#include "blink/util.h"
#include "blink/vfs.h"

static int CloseFd(struct Fd *fd) {
  int rc;
  unassert(fd->cb);
  // If another thread is reading the directory, its stream has to stay. Only
  // the descriptor is closed then, and the stream's memory isn't freed.
  if (RetireFd(fd) && fd->dirstream) {
    rc = VfsClosedir(fd->dirstream);
  } else {
    rc = fd->cb->close(fd->fildes);
  }
  FreeFd(fd);
  return rc;
}

// Whether Blink has this descriptor open for itself.
static bool IsOwnFd(struct System *s, int fd) {
  return IsErrorFd(fd) || IsLogFd(fd) || IsCxxFiltFd(fd) || IsCodFd(fd) ||
         fd == g_ttyfd || IsMappedFileFd(s, fd, 0);
}

// In a fork child: closes the descriptors that other threads of the parent
// were opening or closing at the fork. Whatever opens one has the host do it
// first and lists it afterwards, and whatever closes one takes it off the list
// first. So an unlisted one isn't open yet, or not any more, as far as the
// child can tell, and it couldn't close it: its execve goes by the list.
//
// A new number is the lowest free one. Those below it were on the list, or
// Blink's own, or some other thread's that was at the same point: a few per
// thread, and 253 for a recvmsg that receives descriptors.
void CloseUnlistedFds(struct System *s, int threads) {
#ifdef DISABLE_VFS
  u8 *listed;
  u64 changed = 0;
  struct Dll *e;
  int i, n = s->fds.top;
  IsMappedFileFd(s, -1, &n);
  n += 256 + 4 * threads + 253 * atomic_load(&s->fds.receiving);
  atomic_store(&s->fds.receiving, 0);
  if (!(listed = (u8 *)calloc(1, n))) return;
  for (e = dll_first(s->fds.list); e; e = dll_next(s->fds.list, e)) {
    listed[FD_CONTAINER(e)->fildes] = 1;
  }
  for (i = 0; i < n; ++i) {
    if (!listed[i] && fcntl(i, F_GETFD) != -1 && !IsOwnFd(s, i)) {
      changed |= ForgetEventFd(i);
      close(i);
    }
  }
  free(listed);
  if (changed) SyncWatched(s, changed);
#endif
}

static int CloseFds(struct Dll *fds) {
  int rc = 0;
  struct Dll *e, *e2;
  for (e = dll_first(fds); e; e = e2) {
    e2 = dll_next(fds, e);
    dll_remove(&fds, e);
    rc |= CloseFd(FD_CONTAINER(e));
  }
  return rc;
}

// The descriptor is closed whatever the host reports, so an interrupted close
// has succeeded, and the signal stays pending for the dispatch loop.
// Restarting would close a number another thread may already have been given.
static int FinishClose(int rc) {
  return rc == -1 && errno == EINTR ? 0 : rc;
}

int SysClose(struct Machine *m, i32 fildes) {
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    dll_remove(&m->system->fds.list, &fd->elem);
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) return -1;
  return FinishClose(CloseFd(fd));
}

void SysCloseExec(struct System *s) {
  struct Fd *fd;
  struct Dll *e, *e2, *fds;
  LOCK(&s->fds.lock);
  for (fds = 0, e = dll_first(s->fds.list); e; e = e2) {
    fd = FD_CONTAINER(e);
    e2 = dll_next(s->fds.list, e);
    if (fd->oflags & O_CLOEXEC) {
      dll_remove(&s->fds.list, e);
      dll_make_last(&fds, e);
    }
  }
  UNLOCK(&s->fds.lock);
  CloseFds(fds);
}

#ifndef DISABLE_NONPOSIX

static int SysCloseRangeCloexec(struct Machine *m, u32 first, u32 last) {
  struct Fd *fd;
  struct Dll *e;
  LOCK(&m->system->fds.lock);
  for (e = dll_first(m->system->fds.list); e;
       e = dll_next(m->system->fds.list, e)) {
    fd = FD_CONTAINER(e);
    if (first <= (u32)fd->fildes && (u32)fd->fildes <= last) {
      if (~fd->oflags & O_CLOEXEC) {
        fd->oflags |= O_CLOEXEC;
        VfsFcntl(fd->fildes, F_SETFD, FD_CLOEXEC);
      }
    }
  }
  UNLOCK(&m->system->fds.lock);
  return 0;
}

int SysCloseRange(struct Machine *m, u32 first, u32 last, u32 flags) {
  int rc;
  struct Fd *fd;
  sigset_t block, oldmask;
  struct Dll *e, *e2, *fds;
  if ((flags & ~CLOSE_RANGE_CLOEXEC_LINUX) || first > last) {
    return einval();
  }
  if (flags & CLOSE_RANGE_CLOEXEC_LINUX) {
    return SysCloseRangeCloexec(m, first, last);
  }
  LOCK(&m->system->fds.lock);
  for (fds = 0, e = dll_first(m->system->fds.list); e; e = e2) {
    fd = FD_CONTAINER(e);
    e2 = dll_next(m->system->fds.list, e);
    if (first <= (u32)fd->fildes && (u32)fd->fildes <= last) {
      dll_remove(&m->system->fds.list, e);
      dll_make_last(&fds, e);
    }
  }
  UNLOCK(&m->system->fds.lock);
  unassert(!sigfillset(&block));
  unassert(!pthread_sigmask(SIG_BLOCK, &block, &oldmask));
  rc = CloseFds(fds);
  unassert(!pthread_sigmask(SIG_SETMASK, &oldmask, 0));
  unassert(!(rc == -1 && errno == EINTR));
  return rc;
}

#endif /* DISABLE_NONPOSIX */
