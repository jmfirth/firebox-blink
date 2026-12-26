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
#include "blink/endian.h"
#include "blink/errno.h"
#include "blink/fds.h"
#include "blink/fspath.h"
#include "blink/log.h"
#include "blink/macros.h"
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
static bool SameFile(int dirfd, const char *path, const char *as) {
  struct stat a, b;
  return !VfsStat(dirfd, path, &a, 0) && !VfsStat(AT_FDCWD, as, &b, 0) &&
         a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// Splits the last component off a path: "a/b//" is "b" in "a/". Returns the
// directory ("." for a bare name), to be freed.
static char *SplitPath(const char *path, const char **name, size_t *len) {
  size_t end = strlen(path), start;
  while (end && path[end - 1] == '/') --end;
  for (start = end; start && path[start - 1] != '/';) --start;
  *name = path + start;
  *len = end - start;
  return start ? strndup(path, start) : strdup(".");
}

static bool HasThread(struct System *s, int tid) {
  bool found = false;
  LOCK(&s->machines_lock);
  for (struct Dll *e = dll_first(s->machines); e; e = dll_next(s->machines, e))
    found |= MACHINE_CONTAINER(e)->tid == tid;
  UNLOCK(&s->machines_lock);
  return found;
}

// The proc files that describe the guest program instead of the wasm
// instance running it. Nothing is decided from the spelling of the path.
// The file system resolves the directory the name is in, as it would for
// any open, so a missing component, a symlink, ".." and a directory
// descriptor all mean what they mean on Linux; the directory is then
// recognised by identity, as the runtime's /proc or its /proc/self. The
// runtime has no directory per thread, so thread-self and task/<tid> are
// taken as names inside those two. Only the last name is compared, and a
// record reached through a symlink to the file itself is not recognised.
// Returns the record's kind and the task it describes, or null for a file
// the runtime serves.
static const char *GuestProcKind(struct Machine *m, int dirfildes,
                                 const char *path, int *tid) {
  static const char *const kKinds[] = {"statm", "status", "smaps", "maps",
                                       "stat",  "auxv",   "comm",  "cmdline"};
  struct System *s = m->system;
  const char *kind = 0, *name, *sub;
  size_t len, sublen;
  int dirfd = GetDirFildes(dirfildes);
  char *dir = SplitPath(path, &name, &len), *up = 0, *upup = 0;
  for (size_t i = 0; i < ARRAYLEN(kKinds); ++i) {
    if (len == strlen(kKinds[i]) && !memcmp(name, kKinds[i], len)) kind = kKinds[i];
  }
  *tid = 0;
  if (len == 7 && !memcmp(name, "cpuinfo", 7)) {
    kind = dir && SameFile(dirfd, dir, "/proc") ? "cpuinfo" : 0;
  } else if (kind && dir) {
    if (SameFile(dirfd, dir, "/proc/self")) {
      *tid = s->pid;
    } else if ((up = SplitPath(dir, &sub, &sublen)) && sublen == 11 &&
               !memcmp(sub, "thread-self", 11) && SameFile(dirfd, up, "/proc")) {
      *tid = m->tid;
    } else if (up && sublen && sublen < 11 && strspn(sub, "0123456789") == sublen) {
      int task = atoi(sub);
      if ((upup = SplitPath(up, &sub, &sublen)) && sublen == 4 &&
          !memcmp(sub, "task", 4) && SameFile(dirfd, upup, "/proc/self") &&
          HasThread(s, task)) {
        *tid = task;
      }
    }
    if (!*tid) kind = 0;
  } else {
    kind = 0;
  }
  free(upup);
  free(up);
  free(dir);
  return kind;
}

static int CountThreads(struct System *s) {
  int threads = 0;
  LOCK(&s->machines_lock);
  for (struct Dll *e = dll_first(s->machines); e; e = dll_next(s->machines, e))
    ++threads;
  UNLOCK(&s->machines_lock);
  return threads;
}

// The task a record describes, as it is while the record is rendered.
struct GuestTask {
  int tid;
  char comm[16];
  u64 sigmask;
  u64 pending;
};

// The process's records are its first thread's. Linux keeps that thread's
// name and mask after it exits. Here they go with it, and the thread that
// reads stands in.
static bool FindGuestTask(struct Machine *m, int tid, struct GuestTask *t) {
  struct System *s = m->system;
  struct Machine *it, *found = 0;
  LOCK(&s->machines_lock);
  for (struct Dll *e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    if ((it = MACHINE_CONTAINER(e))->tid == tid) found = it;
  }
  if (!found && tid == s->pid) found = m;
  if (found) {
    t->tid = tid;
    memcpy(t->comm, found->comm, sizeof(t->comm));
    t->comm[sizeof(t->comm) - 1] = 0;
    t->sigmask = found->sigmask;
    t->pending = found->signals;
  }
  UNLOCK(&s->machines_lock);
  return !!found;
}

static void GuestDispositions(struct System *s, u64 *ign, u64 *caught) {
  *ign = *caught = 0;
  LOCK(&s->sig_lock);
  for (int i = 0; i < 64; ++i) {
    if (s->hands[i].handler == 1) *ign |= (u64)1 << i;
    if (s->hands[i].handler > 1) *caught |= (u64)1 << i;
  }
  UNLOCK(&s->sig_lock);
}

// The runtime's stat line is right about what the guest shares with its
// instance: process ids, state, times and start time. Its name, thread
// count, size, resident set and the four signal sets are the instance's
// own, so those are the guest's, and a thread's line leads with its id.
static void GuestStat(struct Machine *m, const struct GuestTask *t,
                      struct Buffer *b, long vss, long rss) {
  char line[1024];
  ssize_t got;
  size_t n = 0;
  int fd, field = 2, threads = CountThreads(m->system);
  if ((fd = VfsOpen(AT_FDCWD, "/proc/self/stat", O_RDONLY | O_CLOEXEC, 0)) == -1)
    return;
  while (n < sizeof(line) - 1 &&
         (got = VfsRead(fd, line + n, sizeof(line) - 1 - n)) > 0) {
    n += got;
  }
  VfsClose(fd);
  line[n] = 0;
  char *open = strchr(line, '('), *close = strrchr(line, ')');
  if (!open || !close) return;
  u64 ign, caught, low = 0x7fffffff;  // Linux prints 31 signals of each set
  GuestDispositions(m->system, &ign, &caught);
  AppendFmt(b, "%d (%s)", t->tid, t->comm);
  for (char *p = close + 1; *p == ' ';) {
    char *q = p + 1;
    while (*q && *q != ' ' && *q != '\n') ++q;
    switch (++field) {
      case 20:
        AppendFmt(b, " %d", threads);
        break;
      case 23:
        AppendFmt(b, " %" PRIu64, (u64)vss * 4096);
        break;
      case 24:
        AppendFmt(b, " %ld", rss);
        break;
      case 31:
        AppendFmt(b, " %" PRIu64, t->pending & low);
        break;
      case 32:
        AppendFmt(b, " %" PRIu64, t->sigmask & low);
        break;
      case 33:
        AppendFmt(b, " %" PRIu64, ign & low);
        break;
      case 34:
        AppendFmt(b, " %" PRIu64, caught & low);
        break;
      default:
        AppendData(b, p, q - p);
        break;
    }
    p = q;
  }
  AppendChar(b, '\n');
}

static void GuestStatus(struct Machine *m, const struct GuestTask *t,
                        struct Buffer *b) {
  struct System *s = m->system;
  AppendStr(b, "Name:\t");
  for (const char *p = t->comm; *p; ++p) {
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
            s->pid, t->tid, getppid(), uid, euid, saved_uid, euid,
            gid, egid, saved_gid, egid);
  int count = getgroups(0, 0);
  gid_t *groups;
  if (count > 0 && (groups = calloc(count, sizeof(*groups)))) {
    count = getgroups(count, groups);
    for (int i = 0; i < count; ++i) AppendFmt(b, "%u ", groups[i]);
    free(groups);
  }
  AppendFmt(b, "\nNStgid:\t%d\nNSpid:\t%d\nNSpgid:\t%d\nNSsid:\t%d\n",
            s->pid, t->tid, getpgrp(), getsid(0));
  int cpus = GetCpuCount();
  AppendStr(b, "Cpus_allowed:\t");
  int hi = (cpus - 1) % 32 + 1;
  AppendFmt(b, "%x", 0xffffffffu >> (32 - hi));
  for (int k = hi; k < cpus; k += 32) AppendStr(b, ",ffffffff");
  AppendStr(b, "\nCpus_allowed_list:\t0");
  if (cpus > 1) AppendFmt(b, "-%d", cpus - 1);
  AppendChar(b, '\n');
  int threads = CountThreads(s);
  u64 ign, caught;
  GuestDispositions(s, &ign, &caught);
  AppendFmt(b, "Threads:\t%d\nSigBlk:\t%016" PRIx64 "\nSigIgn:\t%016" PRIx64
               "\nSigCgt:\t%016" PRIx64 "\n", threads, t->sigmask, ign, caught);
}

// Renders a record. False if the task it describes is gone (ESRCH).
static bool GuestRecord(struct Machine *m, const struct GuestProc *proc,
                        struct Buffer *b) {
  struct System *s = m->system;
  const char *kind = proc->kind;
  struct GuestTask task, *t = &task;
  long vss = 0, resident = 0;
  if (!strcmp(kind, "cpuinfo")) {
    // One record per processor the guest can be scheduled on: the count
    // status and sched_getaffinity report. Features names what HWCAP holds.
    for (int i = 0, cpus = GetCpuCount(); i < cpus; ++i)
      AppendFmt(b, "processor\t: %d\nFeatures\t: fp asimd aes pmull sha1 sha2 crc32 sha512\nCPU architecture: 8\n\n", i);
    return true;
  }
  if (!FindGuestTask(m, proc->tid, t)) return false;
  if (!strcmp(kind, "auxv")) {
    AppendData(b, (const char *)s->auxv, s->auxv_size);  // as captured at exec
    return true;
  }
  if (!strcmp(kind, "cmdline")) {
    AppendData(b, s->cmdline, s->cmdline_size);  // as captured at exec
    return true;
  }
  if (!strcmp(kind, "comm")) {
    AppendFmt(b, "%s\n", t->comm);
    return true;
  }
  if (!strcmp(kind, "status")) GuestStatus(m, t, b);
  LOCK(&s->mmap_lock);
  if (!strcmp(kind, "smaps") || !strcmp(kind, "maps")) {
    GuestSmaps(s, b, kind[0] == 's');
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
    vss = s->vss;
    resident = rss;
    if (!strcmp(kind, "stat")) {
      // rendered below, once mmap_lock is released
    } else if (!strcmp(kind, "statm")) {
      AppendFmt(b, "%ld %ld %ld %ld 0 %ld 0\n", (long)s->vss, rss, file + shmem,
                text, s->vm_data + s->vm_stack);
    } else {
      AppendFmt(b, "VmPeak:\t%8ld kB\nVmSize:\t%8ld kB\n"
                   "VmLck:\t%8ld kB\nVmRSS:\t%8ld kB\n"
                   "RssAnon:\t%8ld kB\nRssFile:\t%8ld kB\nRssShmem:\t%8ld kB\n"
                   "VmData:\t%8ld kB\nVmStk:\t%8ld kB\nVmExe:\t%8ld kB\n"
                   "VmLib:\t%8ld kB\n",
                s->vm_peak * 4, (long)s->vss * 4,
                CountLocked(s, 0, s->abi->task_size) * 4, rss * 4, anon * 4, file * 4,
                shmem * 4, s->vm_data * 4, s->vm_stack * 4, text * 4,
                (s->vm_exec > text ? s->vm_exec - text : 0) * 4);
    }
  }
  UNLOCK(&s->mmap_lock);
  if (!strcmp(kind, "stat")) GuestStat(m, t, b, vss, resident);
  return true;
}

// Fork. The child's copy of every descriptor open on a record of this
// process must go on describing this process, which the child cannot ask
// later. So the records are rendered here, before the fork, and the child
// keeps them: they are true of the parent at the moment the two parted.
// The parent drops them again. A descriptor some other thread opens in
// between has no snapshot, and reads in the child as its task being gone.
void SnapshotGuestProcs(struct Machine *m) {
  struct System *s = m->system;
  struct GuestProc **all = 0, *p;
  int n = 0;
  if (s->abi != A64OsAbi()) return;
  LOCK(&s->fds.lock);
  for (struct Dll *e = dll_first(s->fds.list); e; e = dll_next(s->fds.list, e)) {
    if ((p = FD_CONTAINER(e)->proc) && p->tid && !p->frozen && !p->marked) {
      unassert(all = realloc(all, (n + 1) * sizeof(*all)));
      p->marked = true;
      ++p->refs;
      all[n++] = p;
    }
  }
  UNLOCK(&s->fds.lock);
  for (int i = 0; i < n; ++i) {
    struct Buffer b = {0};
    if (!GuestRecord(m, all[i], &b)) {
      free(b.p);
      b = (struct Buffer){0};
    }
    LOCK(&s->fds.lock);
    free(all[i]->atfork.p);
    all[i]->atfork = b;
    all[i]->marked = false;
    UNLOCK(&s->fds.lock);
    DropGuestProc(all[i]);
  }
  free(all);
}

void SettleGuestProcs(struct Machine *m, bool child) {
  struct System *s = m->system;
  struct GuestProc *p;
  if (s->abi != A64OsAbi()) return;
  LOCK(&s->fds.lock);
  for (struct Dll *e = dll_first(s->fds.list); e; e = dll_next(s->fds.list, e)) {
    if (!(p = FD_CONTAINER(e)->proc) || !p->tid) continue;
    if (child && !p->frozen) {
      free(p->record.p);
      p->record = p->atfork;
      p->atfork = (struct Buffer){0};
      p->frozen = true;
    } else if (!child) {
      free(p->atfork.p);
      p->atfork = (struct Buffer){0};
    }
  }
  UNLOCK(&s->fds.lock);
}

// The offset of a guest proc descriptor is its host descriptor's, which is
// how parent and child come to share it. Called with fds.lock held, and
// only while fildes is still this record's descriptor.
static i64 GuestProcTell(struct System *s, int fildes, struct GuestProc *proc) {
  struct Fd *fd = GetFd(&s->fds, fildes);
  if (!fd || fd->proc != proc) return ebadf();
  return VfsSeek(fildes, 0, SEEK_CUR);
}

// sendfile from a guest proc descriptor. The descriptor's own bytes belong
// to the runtime's record of the instance and must never reach the guest.
// Linux can splice cpuinfo and answers EINVAL for a per-process record.
i64 SendGuestProc(struct Machine *m, int fildes, struct GuestProc *proc,
                  int out_fd, u8 *offsetp, u64 count) {
  struct Buffer b = {0};
  struct System *s = m->system;
  i64 rc = 0, pos;
  ssize_t wrote;
  if (strcmp(proc->kind, "cpuinfo")) {
    DropGuestProc(proc);
    return einval();
  }
  GuestRecord(m, proc, &b);
  LOCK(&s->fds.lock);
  pos = offsetp ? (i64)Read64(offsetp) : GuestProcTell(s, fildes, proc);
  UNLOCK(&s->fds.lock);
  if (pos < 0) rc = -1;
  while (pos >= 0 && count && pos < b.i) {
    size_t n = MIN(count, (u64)(b.i - pos));
    if ((wrote = VfsWrite(out_fd, b.p + pos, n)) == -1) {
      if (!rc) rc = -1;
      break;
    }
    pos += wrote;
    rc += wrote;
    count -= wrote;
  }
  if (pos >= 0) {
    LOCK(&s->fds.lock);
    if (offsetp) Write64(offsetp, pos);
    else if (GuestProcTell(s, fildes, proc) >= 0) VfsSeek(fildes, pos, SEEK_SET);
    UNLOCK(&s->fds.lock);
  }
  free(b.p);
  DropGuestProc(proc);
  return rc;
}

// Generate before pinning output pages. Unmap waits for pins with
// mmap_lock held. Neither mmap_lock nor a provider call may be acquired
// under fds.lock. Commit the offset and record together after pinning.
i64 ReadGuestProc(struct Machine *m, int fildes, struct GuestProc *proc,
                  i64 addr, u64 size, i64 offset, bool vector) {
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
  // read fetches current figures, including changes since open. A frozen
  // record is all there is of a process this one was forked from.
  if (!proc->frozen && !GuestRecord(m, proc, &fresh)) {
    rc = esrch();
    goto done;
  }
  InitIovs(&iv);
  if ((vector ? AppendIovsGuest(m, &iv, addr, size, PROT_WRITE)
              : AppendIovsReal(m, &iv, addr, size, PROT_WRITE)) == -1) {
    rc = -1;
  } else {
    LOCK(&s->arm_lock);
    LOCK(&s->fds.lock);
    i64 pos = offset == -1 ? GuestProcTell(s, fildes, proc) : offset;
    if (pos < 0) {
      rc = -1;
    } else if (proc->frozen && !proc->record.p) {
      rc = esrch();
    } else {
      if (!proc->frozen && offset == -1 && fresh.p && (!pos || !proc->record.p)) {
        struct Buffer old = proc->record;
        proc->record = fresh;
        fresh = old;
      }
      struct Buffer *b = proc->frozen || offset == -1 ? &proc->record : &fresh;
      for (unsigned i = 0; i < iv.i && pos < b->i; ++i) {
        size_t n = iv.p[i].iov_len;
        if (n > b->i - pos) n = b->i - pos;
        memcpy(iv.p[i].iov_base, b->p + pos, n);
        pos += n;
        rc += n;
      }
      if (offset == -1) VfsSeek(fildes, pos, SEEK_SET);
    }
    UNLOCK(&s->fds.lock);
    UNLOCK(&s->arm_lock);
  }
  FreeIovs(&iv);
done:
  free(fresh.p);
  DropGuestProc(proc);
  return rc;
}

// A guest proc descriptor needs a host descriptor to stand on: it is what
// fstat sees, and its offset is the record's, shared as any descriptor's
// is. Every read is answered from the guest's record, never from the host
// file. The runtime's own read-only proc file serves, so that no writable
// directory is needed (a temporary file under /tmp made every one of these
// opens fail on a read-only root). The name was a file, so with a trailing
// slash or O_DIRECTORY the open fails as it does for any file.
static int GuestProcOpen(const char *path, int flags) {
  int fd;
  size_t len = strlen(path);
  if ((len && path[len - 1] == '/') || (flags & O_DIRECTORY)) return enotdir();
  if ((flags & O_ACCMODE) != O_RDONLY) return eacces();
  do {
    fd = VfsOpen(AT_FDCWD, "/proc/self/status", O_RDONLY | (flags & O_CLOEXEC), 0);
  } while (fd == -1 && errno == EINTR);
  return fd;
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
  const char *kind = 0;
  int task = 0;
  if (m->system->abi == A64OsAbi()) kind = GuestProcKind(m, dirfildes, path, &task);
  if (kind) {
    fildes = GuestProcOpen(path, sysflags);
  } else
#endif
  {
    RESTARTABLE(fildes = VfsOpen(GetDirFildes(dirfildes), path, sysflags, mode));
  }
  if (fildes != -1) {
    if (oflags & O_TRUNC_LINUX) FileMayHaveShrunk(m->system, fildes);
    if (fildes >= lim) {
      close(fildes);
      fildes = emfile();
    } else {
      LOCK(&m->system->fds.lock);
      unassert(fd = AddFd(&m->system->fds, fildes, sysflags));
#ifdef BLINK_A64
      if (kind) {
        unassert(fd->proc = calloc(1, sizeof(*fd->proc)));
        fd->proc->kind = kind;
        fd->proc->tid = task;
        fd->proc->refs = 1;
      }
#endif
      fd->path = JoinPath(GetDirFildesPath(m->system, dirfildes), path);
      UNLOCK(&m->system->fds.lock);
      if (sysflags & O_TRUNC) FileWritten(m->system, fildes, -1, 0, INT64_MAX);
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
