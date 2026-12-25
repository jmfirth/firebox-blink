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
#include "blink/fds.h"

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/builtin.h"
#include "blink/errno.h"
#include "blink/log.h"
#include "blink/macros.h"
#include "blink/thread.h"
#include "blink/vfs.h"

// Counts for the host process, not for a System: execve makes a new System
// and hands it the old descriptors. Fork copies it, along with the mappings.
static _Atomic(u64) g_fdids;

void InitFds(struct Fds *fds) {
  fds->list = 0;
  unassert(!pthread_mutex_init(&fds->lock, 0));
}

struct Fd *AddFd(struct Fds *fds, int fildes, int oflags) {
  struct Fd *fd;
  if (fildes >= 0) {
    if ((fd = (struct Fd *)calloc(1, sizeof(*fd)))) {
      dll_init(&fd->elem);
      fd->id = atomic_fetch_add(&g_fdids, 1) + 1;
      fd->cb = &kFdCbHost;
      fd->fildes = fildes;
      fd->oflags = oflags;
      fd->refs = 1;
      if (fildes > fds->top) fds->top = fildes;
      unassert(!pthread_mutex_init(&fd->lock, 0));
      dll_make_first(&fds->list, &fd->elem);
    }
    return fd;
  } else {
    einval();
    return 0;
  }
}

struct Fd *ForkFd(struct Fds *fds, struct Fd *fd, int fildes, int oflags) {
  struct Fd *fd2;
  if ((fd2 = AddFd(fds, fildes, oflags))) {
    if (fd) {
      // firebox#7KG: a duplicate is the same kind of descriptor (an epoll
      // instance, a signalfd), not a plain host descriptor
      fd2->cb = fd->cb;
#ifdef BLINK_A64
      if ((fd2->proc = fd->proc)) ++fd2->proc->refs;
#endif
      if (fd->cb->dup) fd->cb->dup(fd->fildes, fildes);
      fd2->path = fd->path ? strdup(fd->path) : 0;
      fd2->socktype = fd->socktype;
      memcpy(&fd2->saddr, &fd->saddr, sizeof(fd->saddr));
    }
  }
  return fd2;
}

struct Fd *GetFd(struct Fds *fds, int fildes) {
  bool lru;
  struct Dll *e;
  if (fildes >= 0) {
    lru = false;
    for (e = dll_first(fds->list); e; e = dll_next(fds->list, e)) {
      if (FD_CONTAINER(e)->fildes == fildes) {
        if (lru) {
          dll_remove(&fds->list, e);
          dll_make_first(&fds->list, e);
        }
        return FD_CONTAINER(e);
      }
      lru = true;
    }
  }
  ebadf();
  return 0;
}

// Locks a descriptor whose refs the caller has raised. False if it was closed
// meanwhile, and then the caller has let go of it.
bool LockFd(struct Fd *fd) {
  LOCK(&fd->lock);
  if (!atomic_load(&fd->closed)) return true;
  UnlockFd(fd);
  return false;
}

void UnlockFd(struct Fd *fd) {
  UNLOCK(&fd->lock);
  FreeFd(fd);
}

// In a fork child: frees the descriptors that other threads of the parent had
// locked. Fork can't take these locks, since a thread may hold one for as
// long as the host takes to read a directory. What such a thread had under way
// is dropped. Its directory stream may be half changed, and locked itself, so
// it's left alone, and the next use opens another at the same position. That
// isn't done here, since it moves the position the parent shares.
void ResetFds(struct Fds *fds) {
#ifdef HAVE_THREADS
  struct Fd *fd;
  struct Dll *e;
  for (e = dll_first(fds->list); e; e = dll_next(fds->list, e)) {
    fd = FD_CONTAINER(e);
    if (!pthread_mutex_trylock(&fd->lock)) {
      UNLOCK(&fd->lock);
    } else {
      unassert(!pthread_mutex_init(&fd->lock, 0));
      fd->dirstream = 0;
    }
    atomic_store(&fd->refs, 1);
  }
#endif
}

// Marks a descriptor that was just taken off the list. Returns whether nobody
// else has it: threads find it under fds.lock, so none can come after that.
// Closing never waits for one that does. The last of them frees the record.
bool RetireFd(struct Fd *fd) {
  atomic_store(&fd->closed, true);
  return atomic_load(&fd->refs) == 1;
}

int CountFds(struct Fds *fds) {
  int n = 0;
  struct Dll *e;
  for (e = dll_first(fds->list); e; e = dll_next(fds->list, e)) {
    ++n;
  }
  return n;
}

#ifdef BLINK_A64
void DropGuestProc(struct GuestProc *proc) {
  if (proc && !--proc->refs) {
    free(proc->record.p);
    free(proc->atfork.p);
    free(proc);
  }
}
#endif

// Lets go of a descriptor. The last one to do so frees it.
void FreeFd(struct Fd *fd) {
  if (fd && atomic_fetch_sub(&fd->refs, 1) == 1) {
    unassert(!pthread_mutex_destroy(&fd->lock));
#ifdef BLINK_A64
    DropGuestProc(fd->proc);
#endif
    free(fd->path);
    free(fd);
  }
}

void DestroyFds(struct Fds *fds) {
  struct Dll *e, *e2;
  for (e = dll_first(fds->list); e; e = e2) {
    e2 = dll_next(fds->list, e);
    dll_remove(&fds->list, e);
    FreeFd(FD_CONTAINER(e));
  }
  unassert(!fds->list);
  unassert(!pthread_mutex_destroy(&fds->lock));
}

static int GetFdSocketType(int fildes, int *type) {
  socklen_t len = sizeof(*type);
  return VfsGetsockopt(fildes, SOL_SOCKET, SO_TYPE, type, &len);
}

void InheritFd(struct Fd *fd) {
#ifndef DISABLE_SOCKETS
  socklen_t addrlen;
  if (!fd) return;
  if (!GetFdSocketType(fd->fildes, &fd->socktype)) {
    addrlen = sizeof(fd->saddr);
    VfsGetsockname(fd->fildes, (struct sockaddr *)&fd->saddr, &addrlen);
  }
#endif
}

void AddStdFd(struct Fds *fds, int fildes) {
  int flags;
  if ((flags = VfsFcntl(fildes, F_GETFL, 0)) >= 0) {
    InheritFd(AddFd(fds, fildes, flags));
  }
}
