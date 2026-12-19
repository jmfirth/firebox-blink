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
#include <inttypes.h>
#include <stdio.h>
#include "blink/buffer.h"
#include "blink/bus.h"
#include "blink/iovs.h"
#include "blink/util.h"
#include <sys/mman.h>
#if defined(BLINK_A64) && defined(__wasi__)
#include <wasi/api_firebox.h>
#endif
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/osmemory.h"
#include "blink/atomic.h"
#include "blink/debug.h"
#include "blink/errno.h"
#include "blink/fds.h"
#include "blink/fspath.h"
#include "blink/log.h"
#include "blink/overlays.h"
#include "blink/random.h"
#include "blink/syscall.h"
#include "blink/thread.h"
#include "blink/vfs.h"
#include "blink/xlat.h"

static int SysTmpfile(struct Machine *m, i32 dirfildes, i64 pathaddr,
                      i32 oflags, i32 mode) {
  long i;
  int lim;
  u64 rng;
  int tmpdir;
  int fildes;
  int sysflags;
  char name[13];
  int supported;
  int unsupported;
  sigset_t ss, oldss;
  sysflags = O_CREAT | O_EXCL | O_CLOEXEC;
  switch (oflags & O_ACCMODE_LINUX) {
    case O_RDWR_LINUX:
      sysflags |= O_RDWR;
      break;
    case O_WRONLY_LINUX:
      sysflags |= O_WRONLY;
      break;
    default:
      LOGF("O_TMPFILE must O_WRONLY or O_RDWR");
      return einval();
  }
  supported =
      O_ACCMODE_LINUX | O_CLOEXEC_LINUX | O_EXCL_LINUX | O_LARGEFILE_LINUX;
  if ((unsupported = oflags & ~supported)) {
    LOGF("O_TMPFILE unsupported flags %#x", unsupported);
    return einval();
  }
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  unassert(!sigfillset(&ss));
  unassert(!pthread_sigmask(SIG_BLOCK, &ss, &oldss));
  if ((tmpdir = VfsOpen(GetDirFildes(dirfildes), OsString(m, pathaddr),
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)) != -1) {
    if (tmpdir >= lim) {
      VfsClose(tmpdir);
      fildes = emfile();
    } else {
      unassert(GetRandom(&rng, 8, 0) == 8);
      for (i = 0; i < 12; ++i) {
        name[i] = "0123456789abcdefghijklmnopqrstuvwxyz"[rng % 36];
        rng /= 36;
      }
      name[i] = 0;
      if ((fildes = VfsOpen(tmpdir, name, sysflags, mode)) != -1) {
        unassert(!VfsUnlink(tmpdir, name, 0));
        unassert(VfsDup2(fildes, tmpdir) == tmpdir);
        fildes = tmpdir;
        if (oflags & O_CLOEXEC_LINUX) {
          unassert(!VfsFcntl(fildes, F_SETFD, FD_CLOEXEC));
        }
        LOCK(&m->system->fds.lock);
        unassert(AddFd(&m->system->fds, fildes, oflags));
        UNLOCK(&m->system->fds.lock);
      } else {
        unassert(!VfsClose(tmpdir));
      }
    }
  } else {
    fildes = -1;
  }
  unassert(!pthread_sigmask(SIG_SETMASK, &oldss, 0));
  return fildes;
}

#ifdef BLINK_A64
static const char *MemoryProc(struct System *s, const char *path) {
  if (strncmp(path, "/proc/", 6)) return 0;
  path += 6;
  if (!strncmp(path, "self/", 5)) path += 5;
  else {
    char pid[24];
    int n = snprintf(pid, sizeof(pid), "%d/", s->pid);
    if (strncmp(path, pid, n)) return 0;
    path += n;
  }
  if (!strcmp(path, "statm")) return "statm";
  if (!strcmp(path, "status")) return "status";
  if (!strcmp(path, "smaps")) return "smaps";
  return 0;
}

static void GuestStatus(struct Machine *m, struct Buffer *b) {
  struct System *s = m->system;
  AppendStr(b, "Name:\t");
  for (const char *p = m->comm; *p; ++p) {
    if (*p == '\n') AppendStr(b, "\\n");
    else if (*p == '\\') AppendStr(b, "\\\\");
    else AppendChar(b, *p);
  }
#ifdef __wasi__
  uint32_t mask;
  if (!__wasix_proc_umask(__WASIX_UMASK_QUERY, &mask))
    AppendFmt(b, "\nUmask:\t%04o", mask);
#endif
  uid_t uid = getuid(), euid = geteuid(), saved_uid = euid;
  gid_t gid = getgid(), egid = getegid(), saved_gid = egid;
#if defined(__wasi__) || defined(HAVE_SETRESUID)
  getresuid(&uid, &euid, &saved_uid);
  getresgid(&gid, &egid, &saved_gid);
#endif
  AppendFmt(b, "\nState:\tR (running)\nTgid:\t%d\nNgid:\t0\nPid:\t%d\n"
               "PPid:\t%d\nTracerPid:\t0\nUid:\t%u\t%u\t%u\t%u\n"
               "Gid:\t%u\t%u\t%u\t%u\nGroups:\t",
            s->pid, s->pid, getppid(), uid, euid, saved_uid, euid,
            gid, egid, saved_gid, egid);
  int count = getgroups(0, 0);
  gid_t *groups;
  if (count > 0 && (groups = calloc(count, sizeof(*groups)))) {
    count = getgroups(count, groups);
    for (int i = 0; i < count; ++i) AppendFmt(b, "%u ", groups[i]);
    free(groups);
  }
  AppendFmt(b, "\nNStgid:\t%d\nNSpid:\t%d\nNSpgid:\t%d\nNSsid:\t%d\n",
            s->pid, s->pid, getpgrp(), getsid(0));
  int cpus = GetCpuCount();
  AppendStr(b, "Cpus_allowed:\t");
  int hi = (cpus - 1) % 32 + 1;
  AppendFmt(b, "%x", 0xffffffffu >> (32 - hi));
  for (int k = hi; k < cpus; k += 32) AppendStr(b, ",ffffffff");
  AppendStr(b, "\nCpus_allowed_list:\t0");
  if (cpus > 1) AppendFmt(b, "-%d", cpus - 1);
  AppendChar(b, '\n');
  int threads = 0;
  LOCK(&s->machines_lock);
  for (struct Dll *e = dll_first(s->machines); e; e = dll_next(s->machines, e))
    ++threads;
  UNLOCK(&s->machines_lock);
  u64 ign = 0, caught = 0;
  LOCK(&s->sig_lock);
  for (int i = 0; i < 64; ++i) {
    if (s->hands[i].handler == 1) ign |= (u64)1 << i;
    if (s->hands[i].handler > 1) caught |= (u64)1 << i;
  }
  UNLOCK(&s->sig_lock);
  AppendFmt(b, "Threads:\t%d\nSigBlk:\t%016" PRIx64 "\nSigIgn:\t%016" PRIx64
               "\nSigCgt:\t%016" PRIx64 "\n", threads, (u64)m->sigmask, ign, caught);
}

static void GuestMemory(struct Machine *m, const char *kind, struct Buffer *b) {
  struct System *s = m->system;
  if (!strcmp(kind, "status")) GuestStatus(m, b);
  LOCK(&s->mmap_lock);
  if (!strcmp(kind, "smaps")) {
    GuestSmaps(s, b);
  } else {
#if !CAN_64BIT && defined(__wasm_atomics__)
    LOCK(&g_ptelock);
#endif
    long anon = s->resident[0], file = s->resident[1], shmem = s->resident[2];
#if !CAN_64BIT && defined(__wasm_atomics__)
    UNLOCK(&g_ptelock);
#endif
    long rss = anon + file + shmem;
    long text = (s->codesize + 4095) / 4096;
    if (!strcmp(kind, "statm")) {
      AppendFmt(b, "%ld %ld %ld %ld 0 %ld 0\n", (long)s->vss, rss, file + shmem,
                text, s->vm_data + s->vm_stack);
    } else {
      AppendFmt(b, "VmPeak:\t%8ld kB\nVmSize:\t%8ld kB\nVmRSS:\t%8ld kB\n"
                   "RssAnon:\t%8ld kB\nRssFile:\t%8ld kB\nRssShmem:\t%8ld kB\n"
                   "VmData:\t%8ld kB\nVmStk:\t%8ld kB\nVmExe:\t%8ld kB\n"
                   "VmLib:\t%8ld kB\n",
                s->vm_peak * 4, (long)s->vss * 4, rss * 4, anon * 4, file * 4,
                shmem * 4, s->vm_data * 4, s->vm_stack * 4, text * 4,
                (s->vm_exec > text ? s->vm_exec - text : 0) * 4);
    }
  }
  UNLOCK(&s->mmap_lock);
}

// Generate before pinning output pages. Unmap waits for pins with
// mmap_lock held. Neither mmap_lock nor a provider call may be acquired
// under fds.lock. Commit the offset and record together after pinning.
i64 ReadGuestProc(struct Machine *m, struct GuestProc *proc, i64 addr,
                  u64 size, i64 offset, bool vector) {
  struct Buffer fresh = {0};
  struct Iovs iv;
  struct System *s = m->system;
  i64 rc = 0;
  if (!size) goto done;
  if (offset < -1) {
    rc = einval();
    goto done;
  }
  // Continue partial reads from the same record. A rewind or positioned
  // read fetches current figures, including changes since open.
  GuestMemory(m, proc->kind, &fresh);
  InitIovs(&iv);
  if ((vector ? AppendIovsGuest(m, &iv, addr, size, PROT_WRITE)
              : AppendIovsReal(m, &iv, addr, size, PROT_WRITE)) == -1) {
    rc = -1;
  } else {
    LOCK(&s->arm_lock);
    LOCK(&s->fds.lock);
    i64 pos = offset == -1 ? proc->pos : offset;
    if (offset == -1 && fresh.p && (!pos || !proc->record.p)) {
      struct Buffer old = proc->record;
      proc->record = fresh;
      fresh = old;
    }
    struct Buffer *b = offset == -1 ? &proc->record : &fresh;
    for (unsigned i = 0; i < iv.i && pos < b->i; ++i) {
      size_t n = iv.p[i].iov_len;
      if (n > b->i - pos) n = b->i - pos;
      memcpy(iv.p[i].iov_base, b->p + pos, n);
      pos += n;
      rc += n;
    }
    if (offset == -1) proc->pos = pos;
    UNLOCK(&s->fds.lock);
    UNLOCK(&s->arm_lock);
  }
  FreeIovs(&iv);
done:
  free(fresh.p);
  DropGuestProc(proc);
  return rc;
}

// Anonymous seekable snapshots, reopened read-only so writes fail even
// through dup. The auxv bytes are captured at exec, before guest edits.
static int ProcSnapshot(struct Machine *m, const char *path, int flags) {
  static const char cpu[] =
      "processor\t: 0\nFeatures\t:\nCPU architecture: 8\n\n";
  bool aux = !strcmp(path, "/proc/self/auxv");
  const void *data = aux ? (const void *)m->system->auxv : (const void *)cpu;
  size_t size = aux ? m->system->auxv_size : sizeof(cpu) - 1;
  char name[] = "/tmp/.proc-XXXXXX";
  if ((flags & O_ACCMODE) != O_RDONLY) return eacces();
  int fd = mkstemp(name);
  if (fd == -1) return -1;
  // Live proc files have st_size 0. ReadGuestProc supplies the bytes.
  if (MemoryProc(m->system, path)) size = 0;
  int result = -1;
  if (!size || write(fd, data, size) == size)
    result = open(name, O_RDONLY | (flags & O_CLOEXEC));
  int err = errno;
  unlink(name);
  close(fd);
  errno = err;
  return result;
}
#endif

int SysOpenat(struct Machine *m, i32 dirfildes, i64 pathaddr, i32 oflags,
              i32 mode) {
  int lim;
  int fildes;
  int sysflags;
  struct Fd *fd;
  const char *path;
#ifndef O_TMPFILE
#ifndef DISABLE_NONPOSIX
  if ((oflags & O_TMPFILE_LINUX) == O_TMPFILE_LINUX) {
    return SysTmpfile(m, dirfildes, pathaddr, oflags & ~O_TMPFILE_LINUX, mode);
  }
#endif
#endif
  if ((sysflags = XlatOpenFlags(oflags)) == -1) return -1;
  if (!(lim = GetFileDescriptorLimit(m->system))) return emfile();
  if (!(path = OsString(m, pathaddr))) return -1;
  if (!(oflags & O_NOFOLLOW_LINUX)) path = GuestExeAlias(m, path);  // #J1B
#ifdef BLINK_A64
  if (m->system->abi == A64OsAbi() &&
      (!strcmp(path, "/proc/cpuinfo") || !strcmp(path, "/proc/self/auxv") ||
       MemoryProc(m->system, path))) {
    fildes = ProcSnapshot(m, path, sysflags);
  } else
#endif
  {
    RESTARTABLE(fildes = VfsOpen(GetDirFildes(dirfildes), path, sysflags, mode));
  }
  if (fildes != -1) {
    if (fildes >= lim) {
      close(fildes);
      fildes = emfile();
    } else {
      LOCK(&m->system->fds.lock);
      unassert(fd = AddFd(&m->system->fds, fildes, sysflags));
#ifdef BLINK_A64
      const char *kind;
      if (m->system->abi == A64OsAbi() && (kind = MemoryProc(m->system, path))) {
        unassert(fd->proc = calloc(1, sizeof(*fd->proc)));
        fd->proc->kind = kind;
        fd->proc->refs = 1;
      }
#endif
      fd->path = JoinPath(GetDirFildesPath(m->system, dirfildes), path);
      UNLOCK(&m->system->fds.lock);
    }
  } else {
#ifdef __FreeBSD__
    // Address FreeBSD divergence from IEEE Std 1003.1-2008 (POSIX.1)
    // in the case when O_NOFOLLOW is used, but fails due to symlink.
    if (errno == EMLINK) {
      errno = ELOOP;
    }
#endif
#ifdef __NetBSD__
    // Address NetBSD divergence from IEEE Std 1003.1-2008 (POSIX.1)
    // in the case when O_NOFOLLOW is used but fails due to symlink.
    if (errno == EFTYPE) {
      errno = ELOOP;
    }
#endif
  }
  return fildes;
}
