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
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/bitscan.h"
#include "blink/builtin.h"
#include "blink/bus.h"
#include "blink/buffer.h"
#include "blink/debug.h"
#include "blink/errno.h"
#include "blink/signal.h"
#include "blink/fds.h"
#include "blink/jit.h"
#include "blink/linux.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/osabi.h"
#include "blink/macros.h"
#include "blink/map.h"
#include "blink/pml4t.h"
#include "blink/random.h"
#include "blink/thread.h"
#include "blink/threadedcode.h"
#include "blink/timespec.h"
#include "blink/types.h"
#include "blink/util.h"
#include "blink/vfs.h"
#include "blink/x86.h"
#include "blink/xlat.h"

struct Allocator {
  pthread_mutex_t_ lock;
  struct HostPage *pages GUARDED_BY(lock);
  struct HostPage *dirty GUARDED_BY(lock);
} g_allocator = {
    PTHREAD_MUTEX_INITIALIZER_,
};

struct Machine g_bssmachine;

static void FillPage(void *p, int c) {
  memset(p, c, 4096);
}

static void ClearPage(void *p) {
  FillPage(p, 0);
}

// The open file behind private mappings (firebox#PVZ). Like Linux, a mapping
// keeps the file open, so its pages can still be read after the program closed
// its descriptor and after the file was renamed or removed.
struct MappedFile {
  pthread_mutex_t_ lock;  // one load at a time; before filemaps_lock
  int fd;                 // our own handle on the program's open file
  _Atomic(int) refs;      // file maps, and loads under way
  bool regular;           // has a size, past which there is no page
  bool forking;           // fork holds the lock
  u64 serial;             // from 1, in the order they were made
  u64 opened;             // Fd::id of the program's descriptor, or zero
  u64 device, inode;      // may be another file's too: see FileWritten
  i64 size;               // as of the last load; a difference means that the
  struct timespec mtim;   // pages in memory may be older than the file
  struct timespec ctim;
};

static struct HostPage *NewHostPage(void) {
  return (struct HostPage *)malloc(sizeof(struct HostPage));
}

static void FreeHostPage(struct HostPage *hp) {
  free(hp);
}

// Fork holds the host page pool across fork(2) (firebox#YZF): a thread
// that was taking a page from it at that moment does not exist in the
// child, and the child's copy of the lock would stay held.
void LockHostPages(void) {
  LOCK(&g_allocator.lock);
}

void UnlockHostPages(void) {
  UNLOCK(&g_allocator.lock);
}

// Keep retired guest bytes out of allocator metadata. In particular a
// fork child doing exec should not have to dirty every private page it
// inherited just to recycle the address space.
static void RecyclePage(u8 *page, bool dirty) {
  struct HostPage *h;
  unassert((h = NewHostPage()));
  LOCK(&g_allocator.lock);
  h->page = page;
  struct HostPage **list = dirty ? &g_allocator.dirty : &g_allocator.pages;
  h->next = *list;
  *list = h;
  UNLOCK(&g_allocator.lock);
}

// Unused fault allocations and empty tables already contain zeros.
void FreeAnonymousPage(struct System *s, u8 *page) {
  RecyclePage(page, false);
}

static size_t GetBigSize(size_t n) {
  unassert(n);
  long z = FLAG_pagesize;
  return ROUNDUP(n, z);
}

#ifdef __wasm__
int32_t __wasilibc_shm_file(uint32_t op, int fd, uint64_t len, uint64_t *out);
#define kShmFileHold 9
#endif

// Returns a handle on the open file behind `fd`, or -1. close() ends it. With
// `nodup` it is never a duplicate of the descriptor, and -1 with EOPNOTSUPP says
// that there is no other way: closing one would drop the program's fcntl locks.
static int HoldOpenFile(int fd, bool nodup) {
#ifdef __wasm__
  // The host's reference to an open file (firebox#FE3) is no descriptor: the
  // program cannot see its number, and closing it drops no fcntl lock. A flock
  // stays held while it lives, as it does on Linux while the file is mapped.
  // A runtime that does not know it answers EINVAL.
  uint64_t ref;
  int e = __wasilibc_shm_file(kShmFileHold, fd, 0, &ref);
  if (!e) return (int)ref;
  if (e != EINVAL) {
    errno = e;
    return -1;
  }
#endif
  if (nodup) return eopnotsupp();
  return VfsFcntl(fd, F_DUPFD_CLOEXEC, kMinBlinkFd);
}

// Whether a descriptor is one that a mapping holds, and the highest there is.
// A reference of the host is none: those numbers start at 1 << 30.
bool IsMappedFileFd(struct System *s, int fd, int *top) {
  int i;
  bool res = false;
  struct Dll *e;
  struct MappedFile *f;
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    for (i = 0; i < 2; ++i) {
      f = i ? FILEMAP_CONTAINER(e)->shown : FILEMAP_CONTAINER(e)->file;
      if (!f || f->fd >= 1 << 30) continue;
      if (f->fd == fd) res = true;
      if (top && f->fd > *top) *top = f->fd;
    }
  }
  return res;
}

static void DropFile(struct MappedFile *f) {
  if (f && atomic_fetch_sub(&f->refs, 1) == 1) {
    VfsClose(f->fd);
    unassert(!pthread_mutex_destroy(&f->lock));
    free(f);
  }
}

static void FreeFileMap(struct FileMap *fm) {
  if (fm) {
    DropFile(fm->file);
    DropFile(fm->shown);
    free(fm->present);
    free(fm->path);
    free(fm);
  }
}

void FreeBig(void *p, size_t n) {
  if (!p) return;
  unassert(!Munmap(p, n));
}

void *AllocateBig(size_t n, int prot, int flags, int fd, off_t off) {
  void *p = Mmap(0, n, prot, flags, fd, off, "big");
  return p != MAP_FAILED ? p : 0;
}

static void FreePageTable(struct System *s, u8 *page) {
  FreeAnonymousPage(s, page);
  s->memstat.tables -= 1;
  s->rss -= 1;
}

static bool FreeEmptyPageTables(struct System *s, u64 pt, long level) {
  u8 *mi;
  long i;
  bool isempty = true;
  mi = GetPageAddress(s, pt, level == 1);
  for (i = 0; i < 512; ++i) {
    if (level == 4) {
      if (LoadPte(mi + i * 8)) {
        isempty = false;
      }
    } else {
      pt = LoadPte(mi + i * 8);
      if (pt & PAGE_V) {
        if (FreeEmptyPageTables(s, pt, level + 1)) {
          StorePte(mi + i * 8, 0);
        } else {
          isempty = false;
        }
      } else {
        unassert(!pt);
      }
    }
  }
  if (isempty) {
    FreePageTable(s, mi);
  }
  return isempty;
}

static void FreeHostPages(struct System *s) {
  if (!s->real && s->cr3) {
    unassert(!FreeVirtual(s, -0x800000000000, 0x1000000000000));
    unassert(FreeEmptyPageTables(s, s->cr3, 1));
#if 0
    unassert(!s->memstat.committed);
    unassert(!s->memstat.reserved);
    unassert(!s->memstat.tables);
    unassert(!s->vss);
    unassert(!s->rss);
#endif
    s->cr3 = 0;
  } else if (s->real) {
    Munmap(s->real, ROUNDUP(kRealSize, FLAG_pagesize));
  }
  s->real = 0;
}

static void FreeFileMaps(struct System *s) {
  struct Dll *e;
  while ((e = dll_first(s->filemaps))) {
    dll_remove(&s->filemaps, e);
    FreeFileMap(FILEMAP_CONTAINER(e));
  }
}

void CleanseMemory(struct System *s, size_t size) {
  i64 oldrss;
  if (s->memchurn >= (s->rss >> 1)) {
    (void)(oldrss = s->rss);
    FreeEmptyPageTables(s, s->cr3, 1);
    MEM_LOGF("freed %" PRId64 " page tables", oldrss - s->rss);
    s->memchurn = 0;
  }
}

int GetFileDescriptorLimit(struct System *s) {
  u64 lim;
  LOCK(&s->mmap_lock);
  lim = Read64(s->rlim[RLIMIT_NOFILE_LINUX].cur);
  UNLOCK(&s->mmap_lock);
  if (lim > INT_MAX) lim = INT_MAX;
  return lim;
}

long GetMaxVss(struct System *s) {
  return MIN(kMaxVirtual, Read64(s->rlim[RLIMIT_AS_LINUX].cur)) / 4096;
}

long GetMaxRss(struct System *s) {
  return MIN(kMaxResident, Read64(s->rlim[RLIMIT_AS_LINUX].cur)) / 4096;
}

struct System *NewSystem(struct XedMachineMode mode) {
  long i;
  struct System *s;
  unassert(mode.omode == XED_MODE_REAL ||    //
           mode.omode == XED_MODE_LEGACY ||  //
           mode.omode == XED_MODE_LONG);
  unassert(mode.genmode == XED_GEN_MODE_REAL ||  //
           mode.genmode == XED_GEN_MODE_PROTECTED);
  if (posix_memalign((void **)&s, _Alignof(struct System), sizeof(*s))) {
    enomem();
    return 0;
  }
  memset(s, 0, sizeof(*s));
  s->abi = &kX86Abi;
  s->mode = mode;
  if (s->mode.omode == XED_MODE_REAL) {
    u8 *real =
        Mmap(NULL, ROUNDUP(kRealSize, FLAG_pagesize), PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS_, -1, 0, "real");
    if (!real) {
      free(s);
      enomem();
      return 0;
    }
    s->real = real;
    s->gdt_limit = s->idt_limit = 0xFFFF;
    s->gdt_base = s->idt_base = 0;
  }
#ifdef HAVE_JIT
  InitJit(&s->jit, (uintptr_t)JitlessDispatch);
#endif
  InitFds(&s->fds);
  unassert(!pthread_mutex_init(&s->sig_lock, 0));
  unassert(!pthread_mutex_init(&s->mmap_lock, 0));
  unassert(!pthread_mutex_init(&s->filemaps_lock, 0));
#ifdef BLINK_A64
  unassert(!pthread_mutex_init(&s->arm_lock, 0));
#endif
  unassert(!pthread_mutex_init(&s->exec_lock, 0));
  unassert(!pthread_cond_init(&s->machines_cond, 0));
  unassert(!pthread_mutex_init(&s->machines_lock, 0));
  unassert(!pthread_cond_init(&s->pagelocks_cond, 0));
  unassert(!pthread_mutex_init(&s->pagelocks_lock, 0));
  s->blinksigs = (u64)1 << (SIGSYS_LINUX - 1) |   //
                 (u64)1 << (SIGILL_LINUX - 1) |   //
                 (u64)1 << (SIGFPE_LINUX - 1) |   //
                 (u64)1 << (SIGSEGV_LINUX - 1) |  //
                 (u64)1 << (SIGBUS_LINUX - 1) |   //
                 (u64)1 << (SIGPIPE_LINUX - 1) |  //
                 (u64)1 << (SIGTRAP_LINUX - 1);
  for (i = 0; i < RLIM_NLIMITS_LINUX; ++i) {
    Write64(s->rlim[i].cur, RLIM_INFINITY_LINUX);
    Write64(s->rlim[i].max, RLIM_INFINITY_LINUX);
  }
  s->pid = getpid();
  return s;
}

static void FreeMachineUnlocked(struct Machine *m) {
  THR_LOGF("pid=%d tid=%d FreeMachine", m->system->pid, m->tid);
  UnlockRobustFutexes(m);
  if (IsMakingPath(m)) {
    AbandonJit(&m->system->jit, m->path.jb);
  }
  ForgetPendingSignals(m);
  m->sysdepth = 0;
  CollectPageLocks(m);
  CollectGarbage(m, 0);
  /* firebox#HYS: this thread's Tier-2 map and the guest-heap FbxT2BlockCtx
   * allocations it owns.  Owned per-Machine precisely because the funcrefs
   * they pair with index THIS instance's table; nothing else may free them. */
  FbxT2StateFree(m);
  FbxTcFree(m); /* firebox#P0V: the cache is this Machine's */
  free(m->pagelocks.p);
  free(m->freelist.p);
  free(m);
  if (g_machine == m) {
    g_machine = 0;
  }
}

bool IsOrphan(struct Machine *m) {
  bool res;
  LOCK(&m->system->machines_lock);
  if (m->system->machines == m->system->machines->next &&
      m->system->machines == m->system->machines->prev) {
    unassert(m == MACHINE_CONTAINER(m->system->machines));
    res = true;
  } else {
    res = false;
  }
  UNLOCK(&m->system->machines_lock);
  return res;
}

int CountOtherMachines(struct System *s) {
  int n = 0;
  struct Dll *e;
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    n += MACHINE_CONTAINER(e) != g_machine;
  }
  return n;
}

void KillOtherThreads(struct System *s) {
#ifdef HAVE_THREADS
  int r, t, n;
  struct Dll *e;
  struct Machine *m;
  struct timespec deadline;
  if (atomic_exchange(&s->killer, true)) {
    BlockHostSignals(0);
    FreeMachine(g_machine);
    pthread_exit(0);
  }
StartOver:
  unassert(s == g_machine->system);
  unassert(!dll_is_empty(s->machines));
  /* firebox#CDX: a try is a polling interval in which no other thread
   * exited. Every exiting thread signals machines_cond, so counting wakeups
   * spent the ten tries in a few milliseconds once more than ten threads were
   * unwinding at once, and SIGKILLed threads that were exiting normally (a
   * tokio runtime's worth of threads: Codex `--version` exited 1 instead of
   * 0). The SIGKILL fallback stays for a thread that makes no progress at
   * all, i.e. one stuck in a host call SIGSYS cannot interrupt (#E2M). */
  for (t = 0; !IsOrphan(g_machine);) {
    LOCK(&s->machines_lock);
    n = CountOtherMachines(s);
    for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
      if ((m = MACHINE_CONTAINER(e)) != g_machine) {
        THR_LOGF("pid=%d tid=%d is killing tid %d", s->pid, g_machine->tid,
                 m->tid);
        atomic_store_explicit(&m->killed, true, memory_order_release);
        atomic_store_explicit(&m->attention, true, memory_order_release);
        if (t < 10) {
          pthread_kill(m->thread, SIGSYS);
        } else {
          LOGF("kill9'd thread after 10 tries");
          pthread_kill(m->thread, SIGKILL);
          dll_remove(&s->machines, e);
          UNLOCK(&s->machines_lock);
          goto StartOver;
        }
      }
    }
    deadline = AddTime(GetTime(), FromMilliseconds(kPollingMs));
    r = pthread_cond_timedwait(&s->machines_cond, &s->machines_lock, &deadline);
    unassert(r == 0 || r == ETIMEDOUT);
    if (CountOtherMachines(s) >= n) ++t;
    UNLOCK(&s->machines_lock);
  }
#endif
}

#ifdef HAVE_THREADS
// Clears the lock count of every page table entry under `table`. A page
// lock is taken on the entry FindPageTableEntry stops at: a 4 KiB leaf, or
// a 2 MiB / 1 GiB entry with PAGE_PS.
static void ClearPageLockCounts(struct System *s, u64 table, unsigned level) {
  u8 *base, *slot;
  u64 pt;
  unsigned i;
  if (!(base = GetPageAddress(s, table, level == 39))) return;
  for (i = 0; i < 512; ++i) {
    slot = base + i * 8;
    pt = LoadPte(slot);
    if (!(pt & PAGE_V)) continue;
    if (level == 12 || (pt & PAGE_PS)) {
      if (pt & PAGE_LOCKS) StorePte(slot, pt & ~PAGE_LOCKS);
    } else {
      ClearPageLockCounts(s, pt, level - 9);
    }
  }
}
#endif

// In a fork child: the only thread is the one that forked (g_machine), as
// on Linux. Every other Machine is dropped, and so is every page lock it held
// (firebox#YZF).
//
// It is dropped and not freed. Its thread may have been anywhere when the host
// copied the memory, such as between freeing its compiled blocks and forgetting
// them, and the child would free them again. The memory stays as it is, still
// shared with the parent.
//
// A page lock is two things: a count in the page table entry and a record
// on the locking thread's m->pagelocks. Fork holds pagelocks_lock, which
// stops releases, but taking a lock is lock-free, so the other threads go on
// taking them while the host copies the parent's memory. The child's copies
// of a count and of the record that matches it can come from different
// moments: the record without the count (releasing it asserted `entry &
// PAGE_LOCKS` in ReleasePageLock, in up to half of forkmal runs under wasm
// blink64 and in native Blink on macOS too), or the count without the record
// (a lock no one releases, which a munmap of that page in the child would
// wait on forever). Linux has neither: the other threads' system calls do not
// exist in the child, and neither do their page locks. So the child does not
// release the other threads' records against its copy of the counts; it
// rebuilds the counts from the one set of records that is its own, which the
// forking thread wrote before it forked.
void RemoveOtherThreads(struct System *s) {
#ifdef HAVE_THREADS
  long i;
  bool removed = false;
  struct Dll *e, *g;
  struct Machine *m;
  LOCK(&s->machines_lock);
  for (e = dll_first(s->machines); e; e = g) {
    g = dll_next(s->machines, e);
    m = MACHINE_CONTAINER(e);
    if (m != g_machine) {
      dll_remove(&s->machines, e);
      removed = true;
    }
  }
  // A thread that was waiting left its record on its own stack, and may have
  // been changing the list of them.
  unassert(!pthread_cond_init(&s->machines_cond, 0));
  unassert(!pthread_cond_init(&s->pagelocks_cond, 0));
  UNLOCK(&s->machines_lock);
  if (removed) {
    LOCK(&s->pagelocks_lock);
    if (s->cr3) ClearPageLockCounts(s, s->cr3, 39);
    for (i = 0; i < g_machine->pagelocks.i; ++i) {
      u8 *slot = g_machine->pagelocks.p[i].pslot;
      StorePte(slot, LoadPte(slot) + PAGE_LOCK);
    }
    UNLOCK(&s->pagelocks_lock);
  }
#endif
}

void FreeSystem(struct System *s) {
  THR_LOGF("pid=%d FreeSystem", s->pid);
  unassert(dll_is_empty(s->machines));  // Use KillOtherThreads & FreeMachine
  FreeHostPages(s);
  unassert(!pthread_mutex_destroy(&s->machines_lock));
  unassert(!pthread_cond_destroy(&s->machines_cond));
  unassert(!pthread_mutex_destroy(&s->pagelocks_lock));
  unassert(!pthread_cond_destroy(&s->pagelocks_cond));
  unassert(!pthread_mutex_destroy(&s->exec_lock));
#ifdef BLINK_A64
  unassert(!pthread_mutex_destroy(&s->arm_lock));
  free(s->cmdline);
#endif
  unassert(!pthread_mutex_destroy(&s->mmap_lock));
  // TODO(jart): Figure out why sig_lock sometimes fails to destroy
  (void)pthread_mutex_destroy(&s->sig_lock);
  free(s->elf.interpreter);
  DestroyFds(&s->fds);
  free(s->elf.execfn);
  free(s->elf.prog);
  free(s->elf.exe);
  FreeFileMaps(s);
  unassert(!pthread_mutex_destroy(&s->filemaps_lock));
  free(s->locked);
#ifdef HAVE_JIT
  DestroyJit(&s->jit);
#endif
  free(s);
}

struct Machine *NewMachine(struct System *system, struct Machine *parent) {
  _Static_assert(IS2POW(kMaxThreadIds), "");
  struct Machine *m;
  unassert(system);
  unassert(!parent || system == parent->system);
  if (posix_memalign((void **)&m, _Alignof(struct Machine), sizeof(*m))) {
    enomem();
    return 0;
  }
  // TODO(jart): We shouldn't be doing expensive ops in an allocator.
  LOCK(&system->machines_lock);
  if (parent) {
    memcpy(m, parent, sizeof(*m));
    /* firebox#HYS — MUST NOT INHERIT.  The memcpy above would hand the child
     * the parent's Tier-2 map, whose funcrefs index the PARENT instance's
     * `__indirect_function_table`.  A pthread_create child gets a fresh
     * instance group whose table is at the module's declared minimum, and a
     * fork() child gets a fresh table too; either way every inherited index
     * names a slot the child does not have.  That inheritance, through the
     * SHARED block cache rather than through this memcpy, was the whole of
     * #HYS.  Clearing it here is also a double-free guard: two Machines
     * pointing at one map would both FbxT2StateFree it. */
    m->fbx_t2 = NULL;
    /* firebox#P0V: likewise the threaded-code cache, which is per Machine:
     * a child that shared the parent's buckets would free them twice. */
    memset(&m->tc, 0, sizeof(m->tc));
    memset(&m->path, 0, sizeof(m->path));
    memset(&m->freelist, 0, sizeof(m->freelist));
    memset(&m->pagelocks, 0, sizeof(m->pagelocks));
    ResetInstructionCache(m);
    m->insyscall = false;
    m->nofault = false;
    m->sysdepth = 0;
    m->signals = 0;
  } else {
    memset(m, 0, sizeof(*m));
    ResetCpu(m);
  }
  m->ctid = 0;
  m->oplen = 0;
  m->system = system;
  m->mode = system->mode;
  m->thread = pthread_self();
  Write32(m->sigaltstack.flags, SS_DISABLE_LINUX);
  if (parent) {
    m->tid = (system->next_tid++ & (kMaxThreadIds - 1)) + kMinThreadId;
  } else {
    // TODO(jart): We shouldn't be doing system calls in an allocator.
    m->tid = m->system->pid;
    SetSignalLeader(m);
  }
  dll_init(&m->elem);
  // TODO(jart): Child thread should add itself to system.
  dll_make_first(&system->machines, &m->elem);
  UNLOCK(&system->machines_lock);
  THR_LOGF("new machine thread pid=%d tid=%d", m->system->pid, m->tid);
  return m;
}

void CollectGarbage(struct Machine *m, size_t mark) {
  long i;
  for (i = mark; i < m->freelist.n; ++i) {
    free(m->freelist.p[i]);
  }
  m->freelist.n = mark;
}

void FreeMachine(struct Machine *m) {
  bool orphan;
  struct System *s;
  if (m) {
    unassert((s = m->system));
    m->sysdepth = 0;
    CollectPageLocks(m);
    LOCK(&s->machines_lock);
    dll_remove(&s->machines, &m->elem);
    if (!(orphan = dll_is_empty(s->machines))) {
      unassert(!pthread_cond_signal(&s->machines_cond));
      // it may have been the one to take these
      ForgetPendingSignals(m);
      WakeForSharedSignals(s, 0, SharedPendingSignals());
    }
    UNLOCK(&s->machines_lock);
    FreeMachineUnlocked(m);
    if (orphan) {
      FreeSystem(s);
    } else {
      THR_LOGF("more threads remain in operation");
    }
  }
}

// Takes a page from the pool, a used one first if it will be overwritten. It
// holds zeros unless *dirty says otherwise.
static u8 *TakeHostPage(struct System *s, bool overwrite, bool *dirty) {
  u8 *page;
  size_t i, n;
  struct HostPage *h;
  LOCK(&g_allocator.lock);
  *dirty = overwrite ? !!g_allocator.dirty : !g_allocator.pages;
  struct HostPage **list = *dirty ? &g_allocator.dirty : &g_allocator.pages;
  if ((h = *list)) {
    *list = h->next;
    UNLOCK(&g_allocator.lock);
    page = h->page;
    FreeHostPage(h);
    s->rss += 1;
    return page;
  }
  UNLOCK(&g_allocator.lock);
  *dirty = false;
  n = 64;
  page = (u8 *)AllocateBig(n * 4096, PROT_READ | PROT_WRITE,
                           MAP_ANONYMOUS_ | MAP_PRIVATE, -1, 0);
  if (!page) return 0;
  LOCK(&g_allocator.lock);
  for (i = n; i-- > 1;) {
    unassert((h = NewHostPage()));
    h->page = page + i * 4096;
    h->next = g_allocator.pages;
    g_allocator.pages = h;
  }
  UNLOCK(&g_allocator.lock);
  s->rss += 1;
  return page;
}

u64 AllocateAnonymousPage(struct System *s) {
  bool dirty;
  uintptr_t real;
  u8 *page = TakeHostPage(s, false, &dirty);
  if (!page) return -1;
  // The pop grants exclusive ownership. Clear before returning to any
  // caller, including page tables.
  if (dirty) ClearPage(page);
  real = (uintptr_t)page;
  unassert(!(real & ~PAGE_TA));
  return real | PAGE_HOST | PAGE_U | PAGE_RW | PAGE_V;
}

u64 AllocatePageTable(struct System *s) {
  u64 res;
  if ((res = AllocateAnonymousPage(s)) != -1) {
    s->memstat.tables += 1;
    res &= ~PAGE_U;
  }
  return res;
}

bool IsValidAddrSize(i64 virt, i64 size) {
  virt = (i64)((u64)virt << 16) >> 16;
  return size > 0 &&                 //
         !(virt & 4095) &&           //
         virt >= -0x800000000000 &&  //
         virt < 0x800000000000 &&    //
         size <= 0x1000000000000 &&  //
         virt + size <= 0x800000000000;
}

void InvalidateSystem(struct System *s, bool tlb, bool icache) {
  InvalidateRange(s, 0, INT64_MAX, tlb, icache);
}

// For a change to the pages of [virt, virt + size) alone. The arm64 core then
// keeps what it has looked up elsewhere; the other caches are dropped whole.
void InvalidateRange(struct System *s, i64 virt, i64 size, bool tlb,
                     bool icache) {
#ifdef BLINK_A64
  if (s->abi == A64OsAbi() && (tlb || icache)) {
    LOCK(&s->arm_lock);
    a64_flush_range(virt, size, icache);
    s->arm_flushes++;
    UNLOCK(&s->arm_lock);
  }
#endif
#ifdef HAVE_THREADS
  struct Dll *e;
  struct Machine *m;
  if (tlb || icache) {
    LOCK(&s->machines_lock);
    for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
      m = MACHINE_CONTAINER(e);
      if (tlb) {
        atomic_store_explicit(&m->invalidated, true, memory_order_release);
      }
      if (icache) {
        atomic_store_explicit(&m->opcache->invalidated, true,
                              memory_order_release);
      }
    }
    UNLOCK(&s->machines_lock);
  }
#endif
}

struct FileMap *AddFileMap(struct System *s, i64 virt, i64 size,
                           const char *path, u64 offset) {
  struct FileMap *fm;
  size_t pages, words;
  if (!path) return 0;
  if ((fm = (struct FileMap *)calloc(1, sizeof(struct FileMap)))) {
    fm->virt = virt;
    fm->size = size;
    fm->path = strdup(path);
    fm->offset = offset;
    pages = ROUNDUP(size, 4096) / 4096;
    words = ROUNDUP(pages, 64) / 64;
    if (fm->path && (fm->present = (u64 *)malloc(words * sizeof(u64)))) {
      memset(fm->present, -1, pages / 64 * sizeof(u64));
      if (pages % 64) {
        fm->present[pages / 64] = ((u64)1 << (pages % 64)) - 1;
      }
      fm->pages = pages;
      dll_init(&fm->elem);
      LOCK(&s->filemaps_lock);
      fm->id = ++s->filemap_ids;
      dll_make_first(&s->filemaps, &fm->elem);
      UNLOCK(&s->filemaps_lock);
      ELF_LOGF("AddFileMap(%#" PRIx64 ", %#" PRIx64 ", %s, %#" PRIx64 ")", virt,
               size, path, offset);
      return fm;
    }
  }
  FreeFileMap(fm);
  return 0;
}

static struct FileMap *AddFileMapViaMap(struct System *s, i64 virt, i64 size, int fildes,
                             u64 offset, bool readonly) {
  char *path;
  struct Fd *fd;
  struct FileMap *fm;
  LOCK(&s->fds.lock);
  path = (fd = GetFd(&s->fds, fildes)) ? strdup(fd->path) : 0;
  UNLOCK(&s->fds.lock);
  // a descriptor may have no path, and its mapping still needs its file
  fm = AddFileMap(s, virt, size, path ? path : "", offset);
  if (fm) fm->readonly = readonly;
  free(path);
  if (fm && s->dis && s->onfilemap) {
    s->onfilemap(s, fm);
  }
  return fm;
}

struct FileMap *GetFileMap(struct System *s, i64 virt) {
  u64 i;
  struct Dll *e;
  struct FileMap *fm;
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    fm = FILEMAP_CONTAINER(e);
    if (virt >= fm->virt && virt < fm->virt + fm->size) {
      i = virt - fm->virt;
      i /= 4096;
      if (fm->present[i / 64] & ((u64)1 << (i % 64))) {
        return fm;
      }
    }
  }
  return 0;
}

static void UnmarkFilePage(struct System *s, i64 virt) {
  u64 i;
  bool lru;
  struct Dll *e;
  struct FileMap *fm;
  lru = false;
  LOCK(&s->filemaps_lock);
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    fm = FILEMAP_CONTAINER(e);
    if (virt >= fm->virt && virt < fm->virt + fm->size) {
      unassert(fm->pages);
      i = virt - fm->virt;
      i /= 4096;
      if (fm->present[i / 64] & ((u64)1 << (i % 64))) {
        fm->present[i / 64] &= ~((u64)1 << (i % 64));
        if (!--fm->pages) {
          dll_remove(&s->filemaps, e);
          FreeFileMap(fm);
        } else if (lru) {
          dll_remove(&s->filemaps, e);
          dll_make_first(&s->filemaps, e);
        }
        break;
      }
    }
    lru = true;
  }
  UNLOCK(&s->filemaps_lock);
}

static void WaitForPageToNotBeLocked(struct System *s, i64 virt, u8 *pte) {
  unassert(g_machine);
#ifdef DEBUG
  unassert(!IsOrphan(g_machine));
  unassert(!HasPageLock(g_machine, virt & -4096));
#endif
  LOCK(&s->pagelocks_lock);
  while (LoadPte(pte) & PAGE_LOCKS) {
    unassert(!pthread_cond_wait(&s->pagelocks_cond, &s->pagelocks_lock));
  }
  UNLOCK(&s->pagelocks_lock);
}

#ifdef BLINK_A64
static void AccountVma(struct System *s, u64 pt, long n) {
  if (pt & PAGE_STACK) s->vm_stack += n;
  else if (!(pt & (PAGE_XD | PAGE_RW))) s->vm_exec += n;
  else if ((pt & (PAGE_RW | PAGE_MUG)) == PAGE_RW) s->vm_data += n;
}

static void DiscardResident(struct System *s, u8 *slot) {
  u64 pt;
  do {
    pt = LoadPte(slot);
    if ((pt & (PAGE_COLD | PAGE_SEEN)) == PAGE_COLD) return;
  } while (!CasPte(slot, pt, (pt | PAGE_COLD) & ~(PAGE_COW | PAGE_SEEN)));
  if (pt & PAGE_COLD) return;  // it held the zero page, which was never charged
  --s->resident[ResidentKind(pt)];
}
#endif

static bool FreePage(struct System *s, i64 virt, u64 entry, u64 size,
                     bool *executable_code_was_made_non_executable,
                     long *rss_delta) {
  u8 *page;
  long pagesize;
  uintptr_t real, mug;
  unassert(entry & PAGE_V);
#ifdef BLINK_A64
  if (s->abi == A64OsAbi()) {
    AccountVma(s, entry, -1);
    if (!(entry & PAGE_COLD)) --s->resident[ResidentKind(entry)];
  }
#endif
  if (entry & PAGE_FILE) UnmarkFilePage(s, virt);
  if (!(entry & PAGE_XD) && !(entry & PAGE_RSRV)) {
    *executable_code_was_made_non_executable = true;
#ifndef DISABLE_JIT
    if (!IsJitDisabled(&s->jit)) {
      ResetJitPage(&s->jit, virt);
    }
#endif
  }
  if ((entry & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) == PAGE_HOST) {
    if (entry & PAGE_RSRV) s->memstat.reserved -= 1;
    else s->memstat.committed -= 1;
    page = (u8 *)(uintptr_t)(entry & PAGE_TA);
    RecyclePage(page, true);
    --*rss_delta;
    return false;
  } else if ((entry & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
             (PAGE_HOST | PAGE_MAP | PAGE_MUG)) {
    pagesize = FLAG_pagesize;
    real = entry & PAGE_TA;
    mug = ROUNDDOWN(real, pagesize);
    unassert(!Munmap((void *)mug, real - mug + size));
    if (entry & PAGE_RSRV) {
      s->memstat.reserved -= 1;
    } else {
      s->memstat.committed -= 1;
      --*rss_delta;
    }
    return false;
  } else if ((entry & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
             (PAGE_HOST | PAGE_MAP)) {
    unassert(!(entry & PAGE_RSRV));
    s->memstat.committed -= 1;
    --*rss_delta;
    return true;  // call is responsible for freeing
  } else if (entry & PAGE_RSRV) {
    s->memstat.reserved -= 1;
    return false;
  } else {
    unassert(!"impossible memory");
    return false;
  }
}

// firebox#P3J: which of the guest's pages are locked, as Linux counts them:
// each page once, however often it was locked, until it is unlocked or
// unmapped. The host's mlock() can't say. It sees Blink's memory, where a
// guest page is part of a larger host page or isn't there yet. All of this
// runs with mmap_lock held.
long CountLocked(const struct System *s, i64 a, i64 b) {
  i64 pages = 0;
  for (int i = 0; i < s->lockedcount; ++i) {
    i64 lo = MAX(a, s->locked[i].a), hi = MIN(b, s->locked[i].b);
    if (lo < hi) pages += (hi - lo) / 4096;
  }
  return pages;
}

void SetLocked(struct System *s, i64 a, i64 b, bool lock) {
  int n = 0;
  struct LockedRange *p, left = {0}, right = {0};
  if (a >= b || (!lock && !s->lockedcount)) return;
  if (s->lockedcount + 2 > s->lockedspace) {
    s->lockedspace = s->lockedspace * 2 + 8;
    unassert(p = (struct LockedRange *)realloc(s->locked,
                                               s->lockedspace * sizeof(*p)));
    s->locked = p;
  }
  // ranges that [a,b) meets give way, and what stays of them is put back
  p = s->locked;
  int at = 0;
  for (int i = 0; i < s->lockedcount; ++i) {
    struct LockedRange e = p[i];
    if (lock ? e.b < a : e.b <= a) {
      p[n++] = e;
      at = n;
    } else if (lock ? e.a > b : e.a >= b) {
      p[n++] = e;
    } else if (lock) {
      a = MIN(a, e.a);
      b = MAX(b, e.b);
    } else {
      if (e.a < a) left = (struct LockedRange){e.a, a};
      if (e.b > b) right = (struct LockedRange){b, e.b};
    }
  }
  if (lock) left = (struct LockedRange){a, b};
  struct LockedRange put[2] = {left, right};
  int k = (left.b != 0) + (right.b != 0);
  if (!left.b) put[0] = right;
  memmove(p + at + k, p + at, (n - at) * sizeof(*p));
  memcpy(p + at, put, k * sizeof(*p));
  s->lockedcount = n + k;
}

// Whether `size` more bytes may be locked. Root holds CAP_IPC_LOCK.
bool MayLockMore(struct System *s, u64 size) {
  struct rlimit lim;
  if (!geteuid() || getrlimit(RLIMIT_MEMLOCK, &lim) ||
      lim.rlim_cur == RLIM_INFINITY) {
    return true;
  }
  u64 max = lim.rlim_cur / 4096, held = CountLocked(s, 0, 0x800000000000);
  return held <= max && size / 4096 <= max - held;
}

static void AddPageToRanges(struct ContiguousMemoryRanges *ranges, i64 virt,
                            i64 end) {
  if (!(ranges->i && ranges->p[ranges->i - 1].b == virt)) {
    if (ranges->i == ranges->n) {
      if (ranges->n) {
        ranges->n += ranges->n >> 1;
      } else {
        ranges->n = 8;
      }
      unassert(ranges->p = (struct ContiguousMemoryRange *)realloc(
                   ranges->p, ranges->n * sizeof(*ranges->p)));
    }
    ranges->p[ranges->i++].a = virt;
  }
  ranges->p[ranges->i - 1].b = virt + MIN(4096, end - virt);
}

// removes page table entries. anonymous pages will be added to the
// system's free list. mug pages will be freed one by one. linear pages
// won't be freed, and will instead have their intervals pooled in the
// ranges data structure; the caller is responsible for freeing those.
static void RemoveVirtual(struct System *s, i64 virt, i64 size,
                          struct ContiguousMemoryRanges *ranges,
                          bool *executable_code_was_made_non_executable,
                          bool *address_space_was_mutated,  //
                          long *vss_delta, long *rss_delta) {
  i64 end;
  u64 i, pt;
  u8 *pp, *pde;
  unsigned pi, p1;
  unassert(!(virt & 4095));
  MEM_LOGF("RemoveVirtual(%#" PRIx64 ", %#" PRIx64 ")", virt, size);
  SetLocked(s, virt, ROUNDUP(virt + size, 4096), false);
  for (pde = 0, end = virt + size; virt < end; virt += (u64)1 << i) {
    for (pt = s->cr3, i = 39;; i -= 9) {
      pi = p1 = (virt >> i) & 511;
      pp = GetPageAddress(s, pt, i == 39) + pi * 8;
      if (i == 12 + 9) pde = pp;
      pt = LoadPte(pp);
      if (i > 12 && !(pt & PAGE_V)) break;
      if (i > 12) continue;
    LastLevel:
      if ((pt & (PAGE_V | PAGE_RSRV | PAGE_HOST | PAGE_MAP | PAGE_MUG |
                 PAGE_FILE | PAGE_LOCKS)) == (PAGE_V | PAGE_RSRV)) {
        // Memory that was only reserved holds nothing to release. A program
        // may have gigabytes of it, so equal neighbours are counted together.
        long n = 0;
        bool raced;
        while (!(raced = !CasPte(pp, pt, 0))) {
          ++n;
          if (virt + 4096 >= end || pi == 511 || LoadPte(pp + 8) != pt) break;
          pi += 1;
          pp += 8;
          virt += 4096;
        }
#ifdef BLINK_A64
        if (s->abi == A64OsAbi()) {
          AccountVma(s, pt, -n);
          if (!(pt & PAGE_COLD)) s->resident[ResidentKind(pt)] -= n;
        }
#endif
        s->memstat.reserved -= n;
        *vss_delta -= n;
        if (n) *address_space_was_mutated = true;
        if (raced) {  // another thread just touched this page
          pt = LoadPte(pp);
          goto LastLevel;
        }
      } else if (pt & PAGE_V) {
        for (;;) {
          if (pt & PAGE_LOCKS) {
            WaitForPageToNotBeLocked(s, virt, pp);
          } else if (CasPte(pp, pt, 0)) {
            break;
          }
          pt = LoadPte(pp);
          unassert(pt & PAGE_V);
        }
        if (FreePage(s, virt, pt, MIN(4096, end - virt),
                     executable_code_was_made_non_executable, rss_delta) &&
            HasLinearMapping()) {
          AddPageToRanges(ranges, virt, end);
        }
        *address_space_was_mutated = true;
        --*vss_delta;
      }
      if (virt + 4096 < end && pi < 511) {
        pi += 1;
        pp += 8;
        pt = LoadPte(pp);
        virt += 4096;
        goto LastLevel;
      } else if (!p1 && pi == 511) {
        // when more than 512*4096 bytes are being unmapped, we
        // opportunistically unmap page directories too, if the
        // requested interval overlaps an entire page table. we
        // guarantee safety because mmap_lock is held, which is
        // required to create/remove (but not edit) the entries
        // therefore if we observed all entries are zero we can
        // say for certain it's safe to free. the only question
        // becomes readers like FindPageTableEntry() that still
        // crawl an old pointer to a free page table. free page
        // tables may be crawled because they always get zero'd
        // before being put into a freelist fifo that cools off
        FreePageTable(s, GetPageAddress(s, LoadPte(pde), i == 39));
        StorePte(pde, 0);
      }
      break;
    }
  }
}

_Noreturn static void PanicDueToMmap(void) {
#ifndef NDEBUG
  WriteErrorString(
      "unrecoverable mmap() crisis: see log for further details\n");
#else
  WriteErrorString(
      "unrecoverable mmap() crisis: Blink was built with NDEBUG\n");
#endif
  exit(250);
}

static int FailDueToHostAlignment(i64 virt, long pagesize, const char *kind) {
  LOGF("app chose mmap %s (%#" PRIx64 ") that's not aligned "
       "to the platform page size (%#lx) while using linear mode "
       "(try using `blink -m`)",
       kind, virt, pagesize);
  return einval();
}

static int DetermineHostProtection(int prot) {
  int sysprot;
  // blink never executes guest memory on metal
  sysprot = prot & ~PROT_EXEC;
  // when memory is being fully virtualized,
  // blink will check permissions on its own
  // note we can't force write permission in
  // some cases such as shared file mappings
  // where the host does check, a writable page is readable (firebox#6M6)
  if (!HasLinearMapping() || (prot & PROT_WRITE)) {
    sysprot |= PROT_READ;
  }
  return sysprot;
}

#define kFileLoad 65536  // read around a touched page, aligned to its size
#define kFileLoadPages (kFileLoad / 4096)

static bool SameTime(struct timespec a, struct timespec b) {
  return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static void NoteFile(struct MappedFile *f, const struct stat *st) {
  f->size = st->st_size;
  f->mtim = st->st_mtim;
  f->ctim = st->st_ctim;
}

// Our own handle on the program's open file `fd`, for a private mapping of
// it. Maps made through one descriptor share it: a library has about four.
// Device and inode cannot tell whether it is the same file, since our runtime
// gives every mount the same device number.
static struct MappedFile *HoldFile(struct System *s, int fd, bool nodup) {
  struct Dll *e;
  struct stat st;
  u64 opened;
  struct Fd *file;
  struct MappedFile *f;
  if (VfsFstat(fd, &st) == -1) return 0;
  LOCK(&s->fds.lock);
  opened = (file = GetFd(&s->fds, fd)) ? file->id : 0;
  UNLOCK(&s->fds.lock);
  for (e = dll_first(s->filemaps); opened && e; e = dll_next(s->filemaps, e)) {
    if (!(f = FILEMAP_CONTAINER(e)->file)) f = FILEMAP_CONTAINER(e)->shown;
    if (f && f->opened == opened) {
      atomic_fetch_add(&f->refs, 1);
      return f;
    }
  }
  if (!(f = (struct MappedFile *)calloc(1, sizeof(*f)))) return 0;
  if ((f->fd = HoldOpenFile(fd, nodup)) == -1) {
    free(f);
    return 0;
  }
  unassert(!pthread_mutex_init(&f->lock, 0));
  f->refs = 1;
  f->regular = S_ISREG(st.st_mode);
  f->opened = opened;
  f->device = st.st_dev;
  f->inode = st.st_ino;
  NoteFile(f, &st);
  LOCK(&s->filemaps_lock);
  f->serial = ++s->mappedfiles;
  UNLOCK(&s->filemaps_lock);
  return f;
}

// Fork takes the lock of every mapped file, so no load is half done in the
// child. mmap_lock is held, so the list holds still.
void LockMappedFiles(struct System *s) {
  struct Dll *e;
  struct MappedFile *f;
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    f = FILEMAP_CONTAINER(e)->file;
    if (f && !f->forking) {
      f->forking = true;
      LOCK(&f->lock);
    }
  }
  LOCK(&s->filemaps_lock);
}

void UnlockMappedFiles(struct System *s) {
  struct Dll *e;
  struct MappedFile *f;
  UNLOCK(&s->filemaps_lock);
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    f = FILEMAP_CONTAINER(e)->file;
    if (f && f->forking) {
      f->forking = false;
      UNLOCK(&f->lock);
    }
  }
}

static u8 *FindLeafPte(struct System *, i64, i64 *);

static bool HasFilePage(struct FileMap *fm, i64 virt) {
  u64 i = (virt - fm->virt) / 4096;
  return virt >= fm->virt && virt < fm->virt + fm->size &&
         (fm->present[i / 64] >> (i % 64) & 1);
}

// Takes a page of a private file mapping out of the program's view. Its next
// access loads it from the file again. The host page stays with the entry: a
// thread that still holds its address then reads or writes this mapping, not
// whatever would have got the page next.
//
// Another thread may write the page, or load it, at any moment. So whatever
// is decided about a page is decided on the entry that is exchanged, and the
// core or a TLB may use an entry only if it is still the same afterwards: who
// exchanges it invalidates them next (see Refill). A page the program wrote
// is its own, and goes only if `written` says so.
static void UnloadPage(struct System *s, i64 virt, u8 *slot, bool written,
                       bool *code) {
  u64 pt, cold = 0;
#ifdef BLINK_A64
  if (s->abi == A64OsAbi()) cold = PAGE_COLD;
#endif
  do {
    pt = LoadPte(slot);
    if (!(pt & PAGE_V) || (pt & PAGE_RSRV)) return;
    if ((pt & PAGE_COW) && !written) return;
  } while (!CasPte(slot, pt,
                   (pt & ~(u64)(PAGE_COW | PAGE_SEEN)) | cold | PAGE_RSRV));
  s->memstat.committed -= 1;
  s->memstat.reserved += 1;
  if (pt & PAGE_MUG) s->rss -= 1;
#ifdef BLINK_A64
  if (cold && !(pt & PAGE_COLD)) --s->resident[ResidentKind(pt)];
#endif
  if (!(pt & PAGE_XD)) {
    *code = true;
#ifndef DISABLE_JIT
    if (!IsJitDisabled(&s->jit)) ResetJitPage(&s->jit, virt);
#endif
  }
}

// Bytes [from, to) of the file changed. On Linux a page the program has not
// written is the file's own, so it changes along with the file; here it is a
// copy, which goes. A page past the new end goes even if it was written, as
// Linux truncates it.
static void UnloadChangedFile(struct System *s, struct MappedFile *f, i64 from,
                              i64 to, i64 end, bool *code) {
  u8 *slot;
  i64 v, last, off, next;
  struct Dll *e;
  struct FileMap *fm;
  LOCK(&s->filemaps_lock);
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    fm = FILEMAP_CONTAINER(e);
    if (fm->file != f) continue;
    v = fm->virt + MAX(ROUNDDOWN(from, 4096) - (i64)fm->offset, 0);
    last = fm->virt + MIN(MAX(to - (i64)fm->offset, 0), fm->size);
    for (; v < last; v += 4096) {
      if (!HasFilePage(fm, v) || !(slot = FindLeafPte(s, v, &next))) continue;
      off = fm->offset + (v - fm->virt);
      UnloadPage(s, v, slot, off >= end, code);
    }
  }
  UNLOCK(&s->filemaps_lock);
}

// firebox#BES: whether the page of a shared mapping at `virt` lies before the end
// of its file; past it an access is SIGBUS. The host says so too, but in its own
// pages, which can hold four of ours. The caller hands the page out before it
// gives back filemaps_lock, which this takes in either case.
//
// The file is asked only for a page past the end as it was last known. So when
// another process cuts it, the host's answer is all there is for the pages
// before that.
bool LockSharedPage(struct System *s, i64 virt) {
  i64 off;
  struct stat st;
  struct FileMap *fm;
  LOCK(&s->filemaps_lock);
  if (!(fm = GetFileMap(s, virt)) || !fm->shown) return true;
  off = fm->offset + (virt - fm->virt);
  if (off < fm->end) return true;
  if (VfsFstat(fm->shown->fd, &st) == -1) return true;
  // never lower: a cut must find every page that was handed out
  fm->end = MAX(fm->end, ROUNDUP((i64)st.st_size, 4096));
  return off < fm->end;
}

// Takes back the pages of a shared mapping past the end of its file, with
// filemaps_lock held: two cuts at once then leave the last size. Returns whether
// any page may have been handed out there; they are [*v, *last).
static bool CutSharedMap(struct System *s, struct FileMap *fm, i64 *v,
                         i64 *last, bool *code) {
  u8 *slot;
  struct stat st;
  i64 x, end, next;
  if (VfsFstat(fm->shown->fd, &st) == -1) return false;
  end = ROUNDUP((i64)st.st_size, 4096);
  if (end >= fm->end) return false;
  *v = fm->virt + MAX(end - fm->offset, 0);
  *last = fm->virt + MIN(fm->size, MAX(fm->end - fm->offset, 0));
  fm->end = end;
  for (x = *v; x < *last; x += 4096) {
    if (HasFilePage(fm, x) && (slot = FindLeafPte(s, x, &next))) {
      UnloadPage(s, x, slot, true, code);
    }
  }
  return *v < *last;
}

// The program set the size of the file behind this descriptor. Pages of its
// shared mappings past the new end are SIGBUS from now on, until the file grows
// again. They are taken back as if they had never been touched, so the threads
// and the arm64 core have to look them up again. Private mappings are left to
// FileWritten.
void FileMayHaveShrunk(struct System *s, int fildes) {
  struct Dll *e;
  struct stat st;
  struct FileMap *fm;
  i64 v, last, low = INT64_MAX, high = 0;
  bool shared = false, code = false;
  LOCK(&s->filemaps_lock);
  for (e = dll_first(s->filemaps); e && !shared;
       e = dll_next(s->filemaps, e)) {
    fm = FILEMAP_CONTAINER(e);
    shared = !fm->file && fm->inode;
  }
  UNLOCK(&s->filemaps_lock);
  if (!shared) return;
  if (VfsFstat(fildes, &st) == -1) {
    InvalidateSystem(s, true, true);
    return;
  }
  LOCK(&s->filemaps_lock);
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    fm = FILEMAP_CONTAINER(e);
    if (fm->file || fm->inode != st.st_ino || fm->device != st.st_dev) continue;
    v = fm->virt;
    last = fm->virt + fm->size;
    if (!fm->shown) code = true;  // its pages were not looked at
    if (!fm->shown || CutSharedMap(s, fm, &v, &last, &code)) {
      low = MIN(low, v);
      high = MAX(high, last);
    }
  }
  UNLOCK(&s->filemaps_lock);
  if (high) InvalidateRange(s, low, high - low, true, code);
}

// Looks whether a mapped file changed, with its lock held, and finds the end
// of its last page. False means that the file cannot be asked.
static bool CheckFile(struct System *s, struct MappedFile *f, i64 *end,
                      bool *unloaded, bool *code) {
  struct stat st;
  if (VfsFstat(f->fd, &st) == -1) return false;
  *end = f->regular ? ROUNDUP((i64)st.st_size, 4096) : INT64_MAX;
  if (st.st_size != f->size || !SameTime(st.st_mtim, f->mtim) ||
      !SameTime(st.st_ctim, f->ctim)) {
    NoteFile(f, &st);
    UnloadChangedFile(s, f, 0, INT64_MAX, *end, code);
    *unloaded = true;
  }
  return true;
}

// Finds the regular file behind a descriptor of the program.
static bool IdentifyFile(struct System *s, int fildes, u64 *device,
                         u64 *inode) {
  struct Fd *fd;
  struct stat st;
  bool regular = false;
  LOCK(&s->fds.lock);
  if ((fd = GetFd(&s->fds, fildes))) {
    if (!fd->kind) {
      fd->kind = kFdOther;
      if (!VfsFstat(fildes, &st) && S_ISREG(st.st_mode)) {
        fd->kind = kFdRegular;
        fd->device = st.st_dev;
        fd->inode = st.st_ino;
      }
    }
    regular = fd->kind == kFdRegular;
    *device = fd->device;
    *inode = fd->inode;
  } else if (!VfsFstat(fildes, &st) && S_ISREG(st.st_mode)) {
    regular = true;
    *device = st.st_dev;
    *inode = st.st_ino;
  }
  UNLOCK(&s->fds.lock);
  return regular;
}

// Returns the next handle on a file after the one numbered `*last`, or null. A
// file mapped through several descriptors has a handle for each. The caller
// keeps its place itself: with a mark in the handle, two threads that write at
// once would each skip what the other one looked at. A handle on
// another file with the same numbers may be among them. For that one nothing
// happens but a look at it and, at worst, a page read again.
static struct MappedFile *NextHandle(struct System *s, u64 device, u64 inode,
                                     u64 *last) {
  struct Dll *e;
  struct MappedFile *f, *next = 0;
  LOCK(&s->filemaps_lock);
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    f = FILEMAP_CONTAINER(e)->file;
    if (f && f->inode == inode && f->device == device && f->serial > *last &&
        (!next || f->serial < next->serial)) {
      next = f;
    }
  }
  if (next) {
    *last = next->serial;
    atomic_fetch_add(&next->refs, 1);
  }
  UNLOCK(&s->filemaps_lock);
  return next;
}

// The program is about to write to this descriptor. If it also maps the file,
// this looks for changes that others made until now: FileWritten accounts for
// the program's own bytes only, and would take theirs for known. Returns the
// file position then, or -1.
i64 FileBeforeWrite(struct System *s, int fildes) {
  i64 end;
  struct MappedFile *f;
  u64 device, inode, last = 0;
  bool mapped = false, unloaded = false, code = false;
  if (!IdentifyFile(s, fildes, &device, &inode)) return -1;
  while ((f = NextHandle(s, device, inode, &last))) {
    mapped = true;
    LOCK(&f->lock);
    CheckFile(s, f, &end, &unloaded, &code);
    UNLOCK(&f->lock);
    DropFile(f);
  }
  if (unloaded) InvalidateSystem(s, true, code);
  return mapped ? VfsSeek(fildes, 0, SEEK_CUR) : -1;
}

// The program wrote `size` bytes to this descriptor. Its private mappings of
// the file show them at once, as on Linux. `offset` is where they went, and
// if that was the file position, `position` is what FileBeforeWrite returned
// and `offset` is -1. If it moved by something else than our bytes, the
// descriptor appends or is written by others too, and the bytes may be
// anywhere.
void FileWritten(struct System *s, int fildes, i64 position, i64 offset,
                 i64 size) {
  int flags;
  struct stat st;
  i64 end, from, to;
  struct MappedFile *f;
  u64 device, inode, last = 0;
  bool known = false, unloaded = false, code = false;
  if (!IdentifyFile(s, fildes, &device, &inode)) return;
  from = 0;
  to = INT64_MAX;
  while ((f = NextHandle(s, device, inode, &last))) {
    if (!known) {
      known = true;
      if (offset == -1) {
        if (position != -1 &&
            VfsSeek(fildes, 0, SEEK_CUR) == position + size) {
          from = position;
          to = position + size;
        }
      } else if (size == INT64_MAX ||
                 ((flags = VfsFcntl(fildes, F_GETFL, 0)) != -1 &&
                  !(flags & O_APPEND))) {
        from = offset;
        to = size == INT64_MAX ? size : offset + size;
      }
    }
    LOCK(&f->lock);
    if (!VfsFstat(f->fd, &st)) {
      end = ROUNDUP((i64)st.st_size, 4096);
      UnloadChangedFile(s, f, from, to, end, &code);
      if (st.st_size < f->size) {
        UnloadChangedFile(s, f, st.st_size, INT64_MAX, end, &code);
      }
      NoteFile(f, &st);
      unloaded = true;
    }
    UNLOCK(&f->lock);
    DropFile(f);
  }
  if (unloaded) InvalidateSystem(s, true, code);
}

// Reads n bytes at off into consecutive or scattered pages. Returns what the
// file had, which is less than n only at its end, or -1.
static i64 ReadFilePages(int fd, u8 **page, int pages, i64 off) {
  int i, n;
  ssize_t got;
  i64 have = 0, want = pages * (i64)4096;
  struct iovec iov[kFileLoadPages];
  while (have < want) {
    for (n = 0, i = have / 4096; i < pages; ++i) {
      u8 *p = page[i];
      size_t k = 4096;
      if (i == have / 4096) p += have % 4096, k -= have % 4096;
      if (n && (u8 *)iov[n - 1].iov_base + iov[n - 1].iov_len == p) {
        iov[n - 1].iov_len += k;
      } else {
        iov[n].iov_base = p;
        iov[n++].iov_len = k;
      }
    }
    got = VfsPreadv(fd, iov, n, off + have);
    if (got == -1) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (!got) break;
    have += got;
  }
  return have;
}

// Loads the page of a private file mapping at `virt`, which was just touched
// and is not in memory, along with its neighbours. Each page becomes visible
// when all of it was read. False leaves the reason in m->segvcode and errno.
//
// When another process changes the file, the pages in memory are the old ones
// until the next load notices. Linux shows such a change at once. POSIX
// leaves it open: "It is unspecified whether modifications to the underlying
// object done after the MAP_PRIVATE mapping is established are visible
// through the MAP_PRIVATE mapping."
//
// The same goes for two cases within one program. A forked child keeps the
// pages it has when its parent changes the file, and the other way round. And
// x86 keeps the old bytes of every loaded page the program may write, since
// only arm64 knows which ones it did write. None of this may ever hold for a
// shared mapping, which is why those don't come here.
bool LoadFilePage(struct Machine *m, i64 virt) {
  u64 id, pt, x;
  struct FileMap *fm;
  struct MappedFile *f;
  int i, first, last, touched, low, high;
  i64 v, base, off, end, have = -1, next;
  u8 *slot, *page[kFileLoadPages];
  bool fresh[kFileLoadPages] = {0};  // pages we took and did not hand over yet
  bool ok = false, unloaded = false, code = false;
  bool nomem = false, dirty;
  struct System *s = m->system;
  LOCK(&s->filemaps_lock);
  f = (fm = GetFileMap(s, virt)) ? fm->file : 0;
  if (f) atomic_fetch_add(&f->refs, 1);
  UNLOCK(&s->filemaps_lock);
  if (!f) {  // another thread unmapped it just now
    m->segvcode = SEGV_MAPERR_LINUX;
    efault();
    return false;
  }
  LOCK(&f->lock);
  // Before reading: the next load sees a change made during the read.
  if (!CheckFile(s, f, &end, &unloaded, &code)) goto Done;
  LOCK(&s->filemaps_lock);
  if (!(fm = GetFileMap(s, virt)) || fm->file != f ||
      !(slot = FindLeafPte(s, virt, &next)) || !IsUnloadedPte(LoadPte(slot))) {
    UNLOCK(&s->filemaps_lock);
    ok = true;  // another thread was faster; the caller looks again
    goto Done;
  }
  id = fm->id;
  off = fm->offset + (virt - fm->virt);
  if (off >= end) {
    UNLOCK(&s->filemaps_lock);
    goto Done;
  }
  // The touched page and the unloaded ones around it. They share a page
  // table, so their entries are neighbours too.
  base = virt & -(i64)kFileLoad;
  first = last = touched = (virt - base) / 4096;
#define SLOT(i) (slot + ((i) - touched) * 8)
#define CAN_LOAD(i)                                            \
  (f->regular && HasFilePage(fm, base + (i) * 4096) &&         \
   off + ((i) - touched) * 4096 < end && IsUnloadedPte(LoadPte(SLOT(i))))
  while (first > 0 && CAN_LOAD(first - 1)) --first;
  while (last + 1 < kFileLoadPages && CAN_LOAD(last + 1)) ++last;
  for (i = first; i <= last; ++i) {
    pt = LoadPte(SLOT(i));
    page[i] = pt & PAGE_HOST ? (u8 *)(uintptr_t)(pt & PAGE_TA) : 0;
  }
  UNLOCK(&s->filemaps_lock);
  for (low = first, high = last, i = first; i <= last; ++i) {
    if (page[i]) continue;
    if (!(page[i] = TakeHostPage(s, true, &dirty))) break;
    fresh[i] = true;
  }
  if (i <= last) {
    nomem = true;
    goto Free;
  }
  have = ReadFilePages(f->fd, page + first, last - first + 1,
                       off - (touched - first) * 4096);
  if (have == -1 && first < last) {
    // the program did not ask for the neighbours, so only its page counts
    first = last = touched;
    have = ReadFilePages(f->fd, page + first, 1, off);
  }
  if (have == -1 || (f->regular && have <= (touched - first) * 4096)) {
    have = -1;  // cannot be read, or the file just became shorter
    goto Free;
  }
  LOCK(&s->filemaps_lock);
  if ((fm = GetFileMap(s, virt)) && fm->id == id) {
    for (i = first; i <= last; ++i) {
      i64 got = have - (i - first) * 4096;
      if (got <= 0 && f->regular) break;
      if (got < 4096) memset(page[i] + MAX(got, 0), 0, 4096 - MAX(got, 0));
      v = base + i * 4096;
      if (!HasFilePage(fm, v)) continue;
      do {
        pt = LoadPte(SLOT(i));
        if (!IsUnloadedPte(pt)) break;
        x = (pt & ~(u64)(PAGE_RSRV | PAGE_TA)) | PAGE_HOST | (uintptr_t)page[i];
        // Only arm64 notices the first store to a page. For x86 every page
        // that may be written counts as written.
        if (s->abi != A64OsAbi() && (pt & PAGE_RW)) x |= PAGE_COW;
      } while (!CasPte(SLOT(i), pt, x));
      if (!IsUnloadedPte(pt)) continue;
      fresh[i] = false;
      s->memstat.committed += 1;
      s->memstat.reserved -= 1;
    }
  }
  UNLOCK(&s->filemaps_lock);
  ok = true;
#undef CAN_LOAD
#undef SLOT
Free:
  for (i = low; i <= high; ++i) {
    if (!fresh[i]) continue;
    RecyclePage(page[i], true);
    s->rss -= 1;
  }
Done:
  UNLOCK(&f->lock);
  DropFile(f);
  if (nomem) {
    m->segvcode = SEGV_MAPERR_LINUX;
    enomem();
  } else if (!ok) {
    m->segvcode = kSegvBus | BUS_ADRERR_LINUX;
    efault();
  }
  // Not under the file's lock: fork takes the locks this needs before it.
  if (unloaded) InvalidateSystem(s, true, code);
  return ok;
}

i64 ReserveVirtual(struct System *s, i64 virt, i64 size, u64 flags, int fd,
                   i64 offset, bool shared, bool fixedmap) {
  u8 *mi;
  int demand;
  int method;
  i64 result;
  bool mutated;
  void *got, *want;
  long i, pagesize;
  int prot, sysprot;
  long vss_delta, rss_delta;
  i64 ti, pt, end, pages, level, entry;
  bool executable_code_was_made_non_executable;
  bool readonly = false;
  u8 *whole = 0;
  struct FileMap *fm = 0;
  struct stat st;
  struct MappedFile *file = 0, *shown = 0;
  struct ContiguousMemoryRanges ranges;

  // we determine these
  unassert(!(flags & PAGE_TA));
  unassert(!(flags & PAGE_MAP));
  unassert(!(flags & PAGE_HOST));
  unassert(!(flags & PAGE_RSRV));
  unassert(s->mode.omode == XED_MODE_LONG);

  // determine memory protection
  prot = GetProtection(flags);
  sysprot = DetermineHostProtection(prot);

  MEM_LOGF("ReserveVirtual(%#" PRIx64 ", %#" PRIx64 ", %s)", virt, size,
           DescribeProt(prot));

  if (!IsValidAddrSize(virt, size)) {
    LOGF("mmap(addr=%#" PRIx64 ", size=%#" PRIx64 ") is not a legal mapping",
         virt, size);
    return einval();
  }

  if (fd != -1 && (offset & 4095)) {
    LOGF("mmap(offset=%#" PRIx64 ") isn't 4096-byte page aligned", offset);
    return einval();
  }

  pagesize = FLAG_pagesize;

  if (HasLinearMapping()) {
    if (virt & (pagesize - 1)) {
      return FailDueToHostAlignment(virt, pagesize, "address");
    }
    if (offset & (pagesize - 1)) {
      return FailDueToHostAlignment(offset, pagesize, "file offset");
    }
  }

  // Ask the host for a shared mapping before anything is changed, so that a
  // refusal is an error for the program and not its end. One host mapping
  // serves the whole range. Its pages are released one by one, which a host
  // with larger pages than the guest's cannot do: there each guest page gets
  // its own below. The host gets no more access than the guest asked for: it may
  // write a writable mapping back to the file though nothing was stored
  // (firebox#82G). ProtectVirtual() widens it on request.
  if (shared && fd != -1) {
    readonly = (VfsFcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY;
  }
  // a device has no end
  if (shared && fd != -1 && !HasLinearMapping() && !VfsFstat(fd, &st) &&
      S_ISREG(st.st_mode) && !(shown = HoldFile(s, fd, true)) &&
      errno != EOPNOTSUPP) {
    return -1;
  }
  if (shared && !HasLinearMapping() && pagesize == 4096) {
    if (!(whole = (u8 *)AllocateBig(
              ROUNDUP(size, 4096), sysprot,
              MAP_SHARED | (fd == -1 ? MAP_ANONYMOUS_ : 0), fd,
              fd == -1 ? 0 : offset))) {
      int e = errno;
      LOGF("host refused shared mapping of %#" PRIx64 " bytes: %s", size,
           DescribeHostErrno(e));
      DropFile(shown);
      errno = e;
      return -1;
    }
  }
  if (fd != -1 && !shared && !HasLinearMapping() &&
      !(file = HoldFile(s, fd, false))) {
    return enomem();
  }

  // remove existing mapping
  vss_delta = 0;
  rss_delta = 0;
  mutated = false;
  executable_code_was_made_non_executable = false;
  pages = ROUNDUP(size, 4096) / 4096;
  if (HasLinearMapping() && FLAG_vabits <= 47) {
    if (fixedmap) {
      method = MAP_FIXED;
    } else if (virt) {
      method = MAP_DEMAND;
    } else {
      method = 0;
    }
  } else {
    if (FLAG_vabits <= 47) {
      demand = MAP_DEMAND;
    } else {
      demand = MAP_FIXED;
    }
    memset(&ranges, 0, sizeof(ranges));
    RemoveVirtual(s, virt, size, &ranges,
                  &executable_code_was_made_non_executable, &mutated,
                  &vss_delta, &rss_delta);
    if (ranges.i) {
      // linear mappings exist within the requested interval
      if (ranges.i == 1 &&          //
          ranges.p[0].a == virt &&  //
          ranges.p[0].b == virt + size) {
        // it should be 100% safe to let the kernel blow it away
        method = MAP_FIXED;
      } else {
        // holes exist; try to create a greenfield
        for (i = 0; i < ranges.i; ++i) {
          Munmap(ToHost(ranges.p[i].a), ranges.p[i].b - ranges.p[i].a);
          mutated = true;
        }
        // errors in Munmap() should propagate to Mmap() below
        method = demand;
      }
      free(ranges.p);
    } else {
      // requested interval should be a greenfield
      method = demand;
    }
  }

  if (HasLinearMapping()) {
    // create a linear mapping. doing this runs the risk of destroying
    // things the kernel put into our address space that blink doesn't
    // know about. systems like linux and freebsd have a feature which
    // lets us report a friendly error to the user, when that happens.
    // the solution is most likely to rebuild with -Wl,-Ttext-segment=
    // please note we need to take off the seatbelt after an execve().
    errno = 0;
    want = virt ? ToHost(virt) : 0;
    // firebox#86C: ask the host for the whole 4096-byte pages this mapping
    // is accounted as (`pages` above), not the guest's byte length. Every
    // later Munmap() of these pages (guest munmap, FreeVirtual at exit) is
    // page-granular, and a host whose munmap matches the mapping's recorded
    // byte length (wasix-libc's emulated mman) refuses a page-rounded unmap
    // of an odd-length map with EINVAL -- which killed every such guest at
    // teardown with `!FreeVirtual(...)`. A kernel rounds the length up the
    // same way, so this is identical on a native host.
    if ((got = Mmap(want, pages * 4096, sysprot,            //
                    (method |                               //
                     (fd == -1 ? MAP_ANONYMOUS_ : 0) |      //
                     (shared ? MAP_SHARED : MAP_PRIVATE)),  //
                    fd, offset, "linear")) != want) {
      if (got == MAP_FAILED && errno == ENOMEM && !mutated) {
        LOGF("host system returned ENOMEM");
        return -1;
      } else if (got == MAP_FAILED && method == MAP_DEMAND && MAP_DENIED &&
                 errno == MAP_DENIED && !mutated) {
        // firebox#RZA: the host refused a MAP_DEMAND (no-clobber) request
        // because something already occupies that address -- on wasm, the
        // host heap shares blink's one linear memory, and wasix-libc now
        // answers EEXIST instead of overwriting it. Nothing was changed on
        // this path (a linear mapping removes nothing first), so this is an
        // ordinary collision, not a crisis: fail the reservation and let the
        // caller answer the guest. For brk() that is exactly Linux's
        // behaviour when the extension collides -- the break stays put and
        // the guest's malloc falls back to mmap.
        LOGF("host refused to clobber %#" PRIx64 "+%#" PRIx64 ": %s", virt,
             size, DescribeHostErrno(errno));
        return -1;
      } else if (got != MAP_FAILED && !want) {
        virt = ToGuest(got);
        unassert(IsValidAddrSize(virt, size));
      } else {
        ERRF("mmap(%#" PRIx64 "[%p], %#" PRIx64 ")"
             " -> %#" PRIx64 "[%p] crisis: %s",
             virt, want, size, ToGuest(got), got,
             (method == MAP_DEMAND && errno == MAP_DENIED)
                 ? "requested memory overlapped blink image or system memory. "
                   "try using `blink -m` to disable memory optimizations, or "
                   "try compiling blink using -Wl,--image-base=0x23000000 or "
                   "possibly -Wl,-Ttext-segment=0x23000000 in LDFLAGS"
                 : DescribeHostErrno(errno));
        PanicDueToMmap();
      }
    }
    s->memstat.committed += pages;
    flags |= PAGE_HOST | PAGE_MAP;
    vss_delta += pages;
    rss_delta += pages;
  } else if (file) {
    // Nothing is read yet: LoadFilePage reads a page when it is touched. The
    // pages come from the pool, not from a host mapping each. Each of those
    // counts against the host's vm.max_map_count, which once capped a guest's
    // file-backed memory at ~256 MiB (firebox#EJM).
    vss_delta += pages;
    s->memstat.reserved += pages;
    flags |= PAGE_RSRV | PAGE_DISK;
  } else if (fd != -1 || shared) {
    vss_delta += pages;
    s->memstat.reserved += pages;
    flags |= PAGE_HOST | PAGE_MAP | PAGE_MUG | PAGE_RSRV;
  } else {
    flags |= PAGE_RSRV;
    vss_delta += pages;
    s->memstat.reserved += pages;
  }

#ifdef BLINK_A64
  // A page becomes guest resident only when accessed, also one that was
  // loaded along with its neighbour.
  if (s->abi == A64OsAbi()) {
    flags |= PAGE_COLD | (fd != -1 ? PAGE_DISK : 0);
    AccountVma(s, flags, pages);
  }
#endif
  MEM_LOGF("reserving virtual [%#" PRIx64 ",%#" PRIx64 ") w/ %" PRId64 " kb",
           virt, virt + size, size / 1024);

  // create a filemap object
  if (fd != -1 && !(flags & PAGE_FILE)) {
    flags |= PAGE_FILE;
    fm = AddFileMapViaMap(s, virt, size, fd, offset, readonly);
  } else if (fd != -1) {
    fm = GetFileMap(s, virt);  // the loader made it, of pages nobody else has
  }
  if (file) {
    unassert(fm && !fm->file && fm->offset == offset);
    fm->file = file;
  }
  if (fm && shown) {
    fm->shown = shown;
    fm->device = shown->device;
    fm->inode = shown->inode;
  } else {
    DropFile(shown);
  }

#ifdef BLINK_A64
  if (fd != -1 && s->abi == A64OsAbi()) {
    struct stat st;
    if (fm && !VfsFstat(fd, &st)) {
      fm->device = st.st_dev;
      fm->inode = st.st_ino;
    }
  }
#endif

  // add pml4t entries ensuring intermediary tables exist
  for (result = virt, end = virt + size;;) {
    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {
      ti = (virt >> level) & 511;
      mi = GetPageAddress(s, pt, level == 39) + ti * 8;
      if (level > 12) {
        pt = LoadPte(mi);
        if (!(pt & PAGE_V)) {
          if ((pt = AllocatePageTable(s)) == -1) {
            WriteErrorString("mmap() crisis: ran out of page table memory\n");
            exit(250);
          }
          StorePte(mi, pt);
        }
        continue;
      }
      for (;;) {
        uintptr_t real;
        if (flags & PAGE_MAP) {
          if (whole) {
            real = (uintptr_t)whole;
            whole += 4096;
          } else if (flags & PAGE_MUG) {
            void *mug;
            off_t mugoff;
            int mugflags;
            long mugsize;
            long mugskew;
            mugsize = MIN(4096, end - virt);
            if (fd != -1) {
              mugskew = offset - ROUNDDOWN(offset, pagesize);
              mugoff = ROUNDDOWN(offset, pagesize);
              mugsize += mugskew;
            } else {
              mugoff = 0;
              mugskew = 0;
            }
            mugflags = (shared ? MAP_SHARED : MAP_PRIVATE) |
                       (fd == -1 ? MAP_ANONYMOUS_ : 0);
            mug = AllocateBig(mugsize, sysprot, mugflags, fd, mugoff);
            if (!mug) {
              ERRF("mmap(virt=%" PRIx64
                   ", size=%ld, flags=%#x, fd=%d, offset=%#" PRIx64
                   ") crisis: %s",
                   virt, mugsize, mugflags, fd, (u64)mugoff,
                   DescribeHostErrno(errno));
              PanicDueToMmap();
            }
            real = (uintptr_t)mug + mugskew;
            offset += 4096;
          } else {
            real = (uintptr_t)ToHost(virt);
          }
          unassert(!(real & ~PAGE_TA));
          entry = real | flags | PAGE_V;
        } else {
          entry = flags | PAGE_V;
        }
        for (;;) {
          pt = LoadPte(mi);
          if (pt & PAGE_LOCKS) {
            unassert(pt & PAGE_V);
            WaitForPageToNotBeLocked(s, virt, mi);
          } else if (CasPte(mi, pt, entry)) {
            break;
          }
        }
        if (pt & PAGE_V) {
          FreePage(s, virt, pt, 4096, &executable_code_was_made_non_executable,
                   &rss_delta);
        }
        if ((virt += 4096) >= end) {
          s->rss += rss_delta;
          s->vss += vss_delta;
#ifdef BLINK_A64
          if (s->vss > s->vm_peak) s->vm_peak = s->vss;
#endif
#ifndef DISABLE_JIT
          if (HasLinearMapping() && !IsJitDisabled(&s->jit)) {
            result = ProtectRwxMemory(s, result, result, size, pagesize, prot);
          }
#endif
          InvalidateRange(s, result, size, !!rss_delta,
                          executable_code_was_made_non_executable);
          return result;
        }
        if (++ti == 512) break;
        mi += 8;
      }
    }
  }
}

i64 FindVirtual(struct System *s, i64 virt, i64 size) {
  u64 i, pt, got, orig_virt = virt;
  (void)orig_virt;
StartOver:
  if (!IsValidAddrSize(virt, size)) {
    LOGF("FindVirtual [%#" PRIx64 ",%#" PRIx64 ") -> "
         "[%#" PRIx64 ",%#" PRIx64 ") not possible",
         orig_virt, orig_virt + size, virt, virt + size);
    return enomem();
  }
  got = 0;
  do {
    for (i = 39, pt = s->cr3;; i -= 9) {
      pt = LoadPte(GetPageAddress(s, pt, i == 39) +
                   (((virt + got) >> i) & 511) * 8);
      if (i == 12 || !(pt & PAGE_V)) break;
    }
    got += (u64)1 << i;
    if ((pt & PAGE_V)) {
      virt += got;
      goto StartOver;
    }
  } while (got < size);
  return virt;
}

int FreeVirtual(struct System *s, i64 virt, i64 size) {
  int rc;
  long i;
  bool mutated;
  long vss_delta, rss_delta;
  bool executable_code_was_made_non_executable;
  struct ContiguousMemoryRanges ranges;
  MEM_LOGF("freeing virtual [%#" PRIx64 ",%#" PRIx64 ") w/ %" PRId64 " kb",
           virt, virt + size, size / 1024);
  if (!IsValidAddrSize(virt, size)) {
    LOGF("invalid addr size");
    return einval();
  }
  vss_delta = 0;
  rss_delta = 0;
  memset(&ranges, 0, sizeof(ranges));
  executable_code_was_made_non_executable = false;
  RemoveVirtual(s, virt, size, &ranges,
                &executable_code_was_made_non_executable, &mutated, &vss_delta,
                &rss_delta);
  for (rc = i = 0; i < ranges.i; ++i) {
    if (Munmap(ToHost(ranges.p[i].a), ranges.p[i].b - ranges.p[i].a)) {
      LOGF("failed to %s subrange"
           " [%" PRIx64 ",%" PRIx64 ") within requested range"
           " [%" PRIx64 ",%" PRIx64 "): %s",
           "munmap", ranges.p[i].a, ranges.p[i].b, virt, virt + size,
           DescribeHostErrno(errno));
      rc = einval();
    }
  }
  free(ranges.p);
  s->vss += vss_delta;
  s->rss += rss_delta;
  s->memchurn -= vss_delta;
  InvalidateRange(s, virt, size, !!rss_delta,
                  executable_code_was_made_non_executable);
  return rc;
}

// Unmaps what a program may have stored into a file, for the end of a process.
// Our runtime writes shared mappings back by itself, but on a host that has no
// page cache for them libc keeps a copy, and munmap() is what writes it.
void ReleaseSharedFiles(struct System *s) {
  struct Dll *e;
  struct FileMap *fm;
  if (HasLinearMapping()) return;  // the host's kernel does it
  for (e = dll_first(s->filemaps); e;) {
    fm = FILEMAP_CONTAINER(e);
    if (fm->file || fm->readonly || fm->offset < 0) {
      e = dll_next(s->filemaps, e);
      continue;
    }
    fm->readonly = true;  // once is enough, also if the record stays
    unassert(!FreeVirtual(s, fm->virt, fm->size));
    e = dll_first(s->filemaps);  // records went away
  }
}

// Returns the leaf page table entry slot for `virt`. If a table above
// it is absent, returns 0 and sets *next to the first address past the
// region that table would have covered.
static u8 *FindLeafPte(struct System *s, i64 virt, i64 *next) {
  u8 *slot;
  u64 pt = s->cr3;
  unsigned level;
  for (level = 39;; level -= 9) {
    slot = GetPageAddress(s, pt, level == 39) + ((virt >> level) & 511) * 8;
    if (level == 12) return slot;
    pt = LoadPte(slot);
    if (!(pt & PAGE_V)) {
      *next = (i64)(((u64)virt >> level) + 1) << level;
      return 0;
    }
  }
}

// The same for the page after the one `slot` describes, or for any page if
// `slot` is null. Programs reserve gigabytes and advise all of it at once (Bun
// does so for 36 of them at its start), so a walk looks up each table once and
// not each page. Caller holds mmap_lock, which keeps the tables in place.
static u8 *NextLeafPte(struct System *s, u8 *slot, i64 virt, i64 *next) {
  if (slot && (virt & (512 * 4096 - 1))) return slot + 8;
  return FindLeafPte(s, virt, next);
}

// mlockall(MCL_CURRENT): every page that is mapped now.
void LockAllVirtual(struct System *s) {
  u8 *slot = 0;
  i64 v = 0, run = -1, next;
  while (v < 0x800000000000) {
    slot = NextLeafPte(s, slot, v, &next);
    bool mapped = slot && (LoadPte(slot) & PAGE_V);
    if (mapped && run == -1) run = v;
    if (!mapped && run != -1) {
      SetLocked(s, run, v, true);
      run = -1;
    }
    v = slot ? v + 4096 : next;
  }
  if (run != -1) SetLocked(s, run, v, true);
}

#ifdef BLINK_A64
// Only smaps needs a per-VMA walk. Skip holes at the highest missing
// level, and never fault pages in to answer a query. Caller holds mmap_lock.
void GuestSmaps(struct System *s, struct Buffer *out, bool detail) {
  const u64 same = PAGE_PROT | PAGE_MUG | PAGE_FILE |
                   PAGE_DISK | PAGE_STACK | PAGE_WIPE | PAGE_NOFORK;
  i64 v = 0, next;
  while (v < 0x800000000000) {
    u8 *slot = FindLeafPte(s, v, &next);
    if (!slot) {
      v = next;
      continue;
    }
    u64 pt = LoadPte(slot);
    if (!(pt & PAGE_V)) {
      v += 4096;
      continue;
    }
    i64 start = v;
    bool locked = !!CountLocked(s, v, v + 4096);
    struct FileMap *fm = pt & PAGE_FILE ? GetFileMap(s, v) : 0;
    u64 off = fm && fm->offset >= 0 ? fm->offset + v - fm->virt : 0;
    long rss = 0, anon = 0;
    u64 page = pt;
    do {
      if (!(page & PAGE_COLD)) {
        rss += 4;
        if (!ResidentKind(page)) anon += 4;
      }
      v += 4096;
      if (v >= 0x800000000000 || !(slot = FindLeafPte(s, v, &next))) break;
      page = LoadPte(slot);
    } while ((page & PAGE_V) && !((page ^ pt) & same) &&
             (!(page & PAGE_FILE) || GetFileMap(s, v) == fm) &&
             (!s->lockedcount || !!CountLocked(s, v, v + 4096) == locked));
    u64 dev = fm ? fm->device : 0;
    AppendFmt(out, "%08" PRIx64 "-%08" PRIx64 " %c%c%c%c %08" PRIx64
                   " %02x:%02x %" PRIu64 " ",
              (u64)start, (u64)v, GetProtection(pt) & PROT_READ ? 'r' : '-',
              pt & PAGE_RW ? 'w' : '-', pt & PAGE_XD ? '-' : 'x',
              pt & PAGE_MUG ? 's' : 'p', off,
              (unsigned)(((dev >> 8) & 0xfff) | ((dev >> 32) & ~0xfffu)),
              (unsigned)((dev & 0xff) | ((dev >> 12) & ~0xffu)),
              fm ? fm->inode : (u64)0);
    if (fm && fm->path) {
      for (char *c = fm->path; *c; ++c) {
        if (*c == '\n') AppendStr(out, "\\012");
        else AppendChar(out, *c);
      }
    }
    if (!detail) {
      AppendChar(out, '\n');  // this line alone is the mapping's maps record
      continue;
    }
    AppendFmt(out, "\nSize: %16" PRId64 " kB\nKernelPageSize:        4 kB\n"
                   "MMUPageSize:           4 kB\nRss: %17ld kB\nAnonymous: %11ld kB\n"
                   "Locked: %14ld kB\n",
              (v - start) >> 10, rss, anon, locked ? rss : 0);
  }
}

// Whether any mapping ends above addr, which is when Linux's find_vma(addr)
// finds one. Caller holds mmap_lock.
bool IsMappedAbove(struct System *s, i64 addr) {
  i64 v = addr & -4096, next;
  while (v >= 0 && v < 0x800000000000) {
    u8 *slot = FindLeafPte(s, v, &next);
    if (!slot) v = next;
    else if (LoadPte(slot) & PAGE_V) return true;
    else v += 4096;
  }
  return false;
}
#endif

// Pooled pages that were shared by MAP_SHARED are host mappings (PAGE_MUG);
// a private file mapping and private anonymous memory are pooled copies.
static bool IsSharedPte(u64 pt) {
  return (pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
         (PAGE_HOST | PAGE_MAP | PAGE_MUG);
}

static struct FileMap *GetFileBacking(struct System *s, i64 virt, u64 pt) {
  struct FileMap *fm;
  if (!(pt & PAGE_FILE)) return 0;
  if (!(fm = GetFileMap(s, virt)) || fm->offset == -1) return 0;
  return fm;
}

// MADV_DONTNEED on one page: the next access sees what a fresh mapping of
// the same kind would hold. Private anonymous memory reads as zero, a
// private file page reads as the file again, and a shared page keeps its
// data, which lives in the shared object (firebox#E3F). The page is
// rewritten in place rather than handed back to the pool, because another
// thread may legally be using it at this moment (Linux lets it), and a
// host page returned to the pool while that thread still holds its address
// would let its stores land in some other mapping.
static int DiscardPage(struct System *s, i64 virt, u8 *slot, u64 pt,
                       bool *code) {
  u8 *page;
  if (pt & PAGE_RSRV) return 0;  // never touched: already a fresh page
  if (IsSharedPte(pt)) return 0;
  if ((pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) == (PAGE_HOST | PAGE_MAP)) {
    // linear mode: the guest page is the host page, so the host decides
#ifdef __linux__
    return madvise(ToHost(virt), 4096, MADV_DONTNEED) ? -1 : 0;
#else
    return einval();
#endif
  }
  unassert((pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) == PAGE_HOST);
  if (pt & PAGE_DISK) {
    UnloadPage(s, virt, slot, true, code);
    return 0;
  }
  page = (u8 *)(uintptr_t)(pt & PAGE_TA);
  if (!(pt & PAGE_XD)) *code = true;
  ClearPage(page);
  return 0;
}

// madvise(2) over [virt, virt + size), with mmap_lock held. The advice and
// the range's alignment were already checked. Like Linux, the mapped parts
// of the range are acted on and an unmapped part makes the result ENOMEM
// (firebox#E3F: blink used to answer every advice with 0 and do nothing,
// which handed allocators that decommit with MADV_DONTNEED their old bytes
// back as fresh zero pages).
int AdviseVirtual(struct System *s, i64 virt, i64 size, int advice) {
  u8 *slot = 0;
  u64 pt, set, clear;
  i64 v, end, next;
  int rc;
  bool hole, shared, file, private_anon, noread, nowrite, code;
  switch (advice) {
    case MADV_NORMAL_LINUX:
    case MADV_RANDOM_LINUX:
    case MADV_SEQUENTIAL_LINUX:
    case MADV_WILLNEED_LINUX:
    case MADV_HUGEPAGE_LINUX:
    case MADV_NOHUGEPAGE_LINUX:
    case MADV_DODUMP_LINUX:
    case MADV_DONTDUMP_LINUX:
      // hints: they change no contents, so ignoring them is faithful
      return IsFullyMapped(s, virt, size) ? 0 : enomem();
    default:
      break;
  }
  // first pass: what the range holds, which decides EINVAL and friends
  hole = shared = file = private_anon = noread = nowrite = false;
  for (v = virt, end = virt + size; v < end;) {
    if (!(slot = NextLeafPte(s, slot, v, &next))) {
      hole = true;
      v = next;
      continue;
    }
    pt = LoadPte(slot);
    if (!(pt & PAGE_V)) {
      hole = true;
    } else {
      if (IsSharedPte(pt)) {
        shared = true;
      } else if (GetFileBacking(s, v, pt)) {
        file = true;
      } else {
        private_anon = true;
      }
      if (!(GetProtection(pt) & PROT_READ)) noread = true;
      if (!(pt & PAGE_RW)) nowrite = true;
    }
    v += 4096;
  }
  set = clear = 0;
  // locked pages keep their contents and stay in memory
  if ((advice == MADV_DONTNEED_LINUX || advice == MADV_FREE_LINUX ||
       advice == MADV_REMOVE_LINUX || advice == MADV_COLD_LINUX ||
       advice == MADV_PAGEOUT_LINUX) &&
      CountLocked(s, virt, virt + size)) {
    return einval();
  }
  switch (advice) {
    case MADV_DONTNEED_LINUX:
    case MADV_DONTNEED_LOCKED_LINUX:
      break;
    case MADV_FREE_LINUX:
      // only private anonymous memory; keeping the bytes is permitted
      if (shared || file) return einval();
      return hole ? enomem() : 0;
    case MADV_REMOVE_LINUX:
      // punches a hole in the backing file; Linux refuses private
      // anonymous memory (EINVAL) and private file mappings (EACCES), and
      // a backing store that cannot punch holes answers EOPNOTSUPP
      if (private_anon) return einval();
      if (file) return eacces();
      if (shared) return eopnotsupp();
      return enomem();
    case MADV_WIPEONFORK_LINUX:
      if (shared || file) return einval();
      set = PAGE_WIPE;
      break;
    case MADV_KEEPONFORK_LINUX:
      clear = PAGE_WIPE;
      break;
    case MADV_DONTFORK_LINUX:
      set = PAGE_NOFORK;
      break;
    case MADV_DOFORK_LINUX:
      clear = PAGE_NOFORK;
      break;
    case MADV_POPULATE_READ_LINUX:
    case MADV_POPULATE_WRITE_LINUX:
      // a page fault would happen anyway; what Linux checks is that one
      // could be satisfied without a signal
      if (advice == MADV_POPULATE_WRITE_LINUX ? nowrite : noread) {
        return einval();
      }
      return hole ? enomem() : 0;
    default:
      // hints: they change no contents, so ignoring them is faithful
      return hole ? enomem() : 0;
  }
  // second pass: act on the mapped pages
  rc = 0;
  code = false;
  slot = 0;
  for (v = virt; v < end;) {
    if (!(slot = NextLeafPte(s, slot, v, &next))) {
      v = next;
      continue;
    }
    for (;;) {
      pt = LoadPte(slot);
      if (!(pt & PAGE_V)) break;
      if (set | clear) {
        if (CasPte(slot, pt, (pt & ~clear) | set)) break;
      } else {
        if (DiscardPage(s, v, slot, pt, &code) == -1) rc = -1;
#ifdef BLINK_A64
        else if (s->abi == A64OsAbi()) DiscardResident(s, slot);
#endif
        break;
      }
    }
    v += 4096;
  }
  if (set) s->forkadvised = true;
  // a decoded copy of code that was just discarded must not run again
  if (!(set | clear)) InvalidateRange(s, virt, size, true, code);
  if (rc == -1) return -1;
  return hole ? enomem() : 0;
}

// In a fork child, before it runs guest code: pages advised MADV_DONTFORK
// are not in the child's address space, and pages advised MADV_WIPEONFORK
// read as zero there (firebox#E3F). The walk only happens in a process that
// ever gave either advice. RemoveOtherThreads has already dropped the page
// locks of the threads that are not in the child (firebox#YZF), so a locked
// DONTFORK page is one the forking thread itself holds, and it is left mapped.
void ApplyForkAdvice(struct Machine *m) {
  u8 *slot;
  u64 pt;
  i64 v, next, start;
  struct System *s = m->system;
  if (!s->forkadvised) return;
  for (start = -1, v = 0; v < 0x800000000000;) {
    if (!(slot = FindLeafPte(s, v, &next))) {
      if (start != -1) unassert(!FreeVirtual(s, start, v - start));
      start = -1;
      v = next;
      continue;
    }
    pt = LoadPte(slot);
    if ((pt & PAGE_V) && (pt & PAGE_NOFORK) && !HasPageLock(m, v)) {
      if (start == -1) start = v;
    } else {
      if (start != -1) unassert(!FreeVirtual(s, start, v - start));
      start = -1;
      if ((pt & PAGE_V) && (pt & PAGE_WIPE) && !(pt & PAGE_RSRV)) {
        if ((pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) == PAGE_HOST) {
          ClearPage((u8 *)(uintptr_t)(pt & PAGE_TA));
#ifdef BLINK_A64
          if (s->abi == A64OsAbi()) DiscardResident(s, slot);
#endif
        } else if ((pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
                   (PAGE_HOST | PAGE_MAP)) {
          ClearPage(ToHost(v));  // linear mode
        }
      }
    }
    v += 4096;
  }
  if (start != -1) unassert(!FreeVirtual(s, start, v - start));
  InvalidateSystem(s, true, true);
}

// firebox#6X4: what a Linux VMA is to mremap(2), read from the page table.
// Blink keeps no VMA list, so a run of pages is one mapping when they share
// protection, fork advice and kind of backing, and, for a file, the same
// file at consecutive offsets. Linux would also keep two adjacent anonymous
// mappings apart that it could not merge; blink sees one.
static int ClassifyPage(struct System *s, i64 virt, u64 pt,
                        struct FileMap **fm) {
  *fm = 0;
  if (!(pt & PAGE_V)) return kVmaNone;
  if (IsSharedPte(pt)) return kVmaShared;
  if ((pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) == (PAGE_HOST | PAGE_MAP)) {
    return kVmaLinear;
  }
  if ((*fm = GetFileBacking(s, virt, pt))) return kVmaFile;
  return kVmaAnon;
}

// Returns the page table entry for `virt`, 0 if there is none.
u64 LoadLeafPte(struct System *s, i64 virt) {
  u8 *slot;
  i64 next;
  return (slot = FindLeafPte(s, virt, &next)) ? LoadPte(slot) : 0;
}

// Returns the kind of mapping at `virt` (kVmaNone if there is none).
int GetVmaKind(struct System *s, i64 virt) {
  struct FileMap *fm;
  return ClassifyPage(s, virt, LoadLeafPte(s, virt), &fm);
}

// Returns where the mapping that holds `virt` ends, looking no further than
// `limit`: `virt` itself if nothing is mapped there, `limit` if the mapping
// reaches it.
i64 GetVmaEnd(struct System *s, i64 virt, i64 limit) {
  i64 v;
  u64 pt0, pt, same;
  int kind0, kind;
  struct FileMap *fm0, *fm;
  same = PAGE_PROT | PAGE_NOFORK | PAGE_WIPE;
  pt0 = LoadLeafPte(s, virt);
  if ((kind0 = ClassifyPage(s, virt, pt0, &fm0)) == kVmaNone) return virt;
  for (v = virt + 4096; v < limit; v += 4096) {
    pt = LoadLeafPte(s, v);
    kind = ClassifyPage(s, v, pt, &fm);
    if (kind != kind0 || (pt & same) != (pt0 & same)) return v;
    if (kind == kVmaFile &&
        (strcmp(fm->path, fm0->path) ||
         fm->offset + (v - fm->virt) != fm0->offset + (v - fm0->virt))) {
      return v;
    }
  }
  return limit;
}

static u8 *MakeLeafPte(struct System *s, i64 virt) {
  u8 *slot;
  u64 pt = s->cr3;
  unsigned level;
  for (level = 39;; level -= 9) {
    slot = GetPageAddress(s, pt, level == 39) + ((virt >> level) & 511) * 8;
    if (level == 12) return slot;
    pt = LoadPte(slot);
    if (!(pt & PAGE_V)) {
      if ((pt = AllocatePageTable(s)) == -1) {
        WriteErrorString("mremap() crisis: ran out of page table memory\n");
        exit(250);
      }
      StorePte(slot, pt);
    }
  }
}

struct FileRun {
  struct MappedFile *file, *shown;
  u64 device, inode;
  char *path;
  i64 virt, size, offset;
  bool readonly;
};

static void FlushFileRun(struct System *s, struct FileRun *fr) {
  i64 v, last;
  struct FileMap *fm;
  bool cut = false, code = false;
  if (!fr->path) return;
  fm = AddFileMap(s, fr->virt, fr->size, fr->path, fr->offset);
  if (fm) {
    LOCK(&s->filemaps_lock);
    fm->device = fr->device;
    fm->inode = fr->inode;
    fm->readonly = fr->readonly;
    fm->file = fr->file;
    fm->shown = fr->shown;
    if (fm->shown) {
      // another thread may have cut the file while its pages were in no map
      fm->end = fm->offset + fm->size;
      cut = CutSharedMap(s, fm, &v, &last, &code);
    }
    UNLOCK(&s->filemaps_lock);
    if (cut) InvalidateRange(s, v, last - v, true, code);
    fr->file = fr->shown = 0;
    if (s->dis && s->onfilemap) s->onfilemap(s, fm);
  }
  DropFile(fr->file);
  DropFile(fr->shown);
  fr->file = fr->shown = 0;
  free(fr->path);
  fr->path = 0;
}

// Moves the mapped pages [from, from + size) to [to, to + size), which the
// caller has unmapped.
static void MoveRun(struct System *s, i64 from, i64 to, i64 size, bool keep) {
  u8 *src;
  u64 pt, left;
  i64 i, v, d, off, next;
  bool code = false;
  struct FileMap *fm;
  struct FileRun fr = {0};
  for (i = 0; i < size; i += 4096) {
    v = from + i;
    d = to + i;
    unassert((src = FindLeafPte(s, v, &next)));
    for (;;) {
      pt = LoadPte(src);
      unassert(pt & PAGE_V);
      // MREMAP_DONTUNMAP: the old page reads as a fresh one of its kind
      left = keep ? (pt & (PAGE_PROT | PAGE_NOFORK | PAGE_WIPE)) |
                        PAGE_RSRV | PAGE_V
                  : 0;
#ifdef BLINK_A64
      if (keep && s->abi == A64OsAbi()) left |= PAGE_COLD;
#endif
      if (pt & PAGE_LOCKS) {
        WaitForPageToNotBeLocked(s, v, src);
      } else if (CasPte(src, pt, left)) {
        break;
      }
    }
    if (pt & PAGE_FILE) {
      if ((fm = GetFileMap(s, v)) && fm->offset != -1) {
        off = fm->offset + (v - fm->virt);
        if (fr.path && fr.virt + fr.size == d && fr.offset + fr.size == off &&
            fr.device == fm->device && fr.inode == fm->inode &&
            fr.readonly == fm->readonly &&
            fr.file == fm->file && fr.shown == fm->shown &&
            !strcmp(fr.path, fm->path)) {
          fr.size += 4096;
        } else {
          FlushFileRun(s, &fr);
          fr.device = fm->device;
          fr.inode = fm->inode;
          fr.readonly = fm->readonly;
          fr.path = strdup(fm->path);
          if ((fr.file = fm->file)) atomic_fetch_add(&fr.file->refs, 1);
          if ((fr.shown = fm->shown)) atomic_fetch_add(&fr.shown->refs, 1);
          fr.virt = d;
          fr.size = 4096;
          fr.offset = off;
        }
      } else {
        pt &= ~PAGE_FILE;  // a description such as [heap] stays behind
      }
      UnmarkFilePage(s, v);
    }
    if (!(pt & PAGE_XD)) {
      code = true;
#ifndef DISABLE_JIT
      if (!IsJitDisabled(&s->jit)) ResetJitPage(&s->jit, v);
#endif
    }
#ifdef BLINK_A64
    if (keep && s->abi == A64OsAbi()) AccountVma(s, left, 1);
#endif
    StorePte(MakeLeafPte(s, d), pt & ~PAGE_LOCKS);
  }
  FlushFileRun(s, &fr);
  if (keep) {
    s->vss += size / 4096;
#ifdef BLINK_A64
    if (s->vss > s->vm_peak) s->vm_peak = s->vss;
#endif
    s->memstat.reserved += size / 4096;
  }
  // nothing was mapped at `to`
  InvalidateRange(s, from, size, true, code);
}

// mremap(2)'s move, with mmap_lock held, for the software MMU (the page
// table entry moves and the host page stays put). Every mapped page of
// [from, from + size) moves with its contents, protection and backing to
// the same offset from `to`, replacing what was mapped there. Pages of `to`
// opposite holes are left alone, as Linux leaves them in a same-size
// MREMAP_FIXED move across several mappings. With `keep`
// (MREMAP_DONTUNMAP), private anonymous memory only, each moved page leaves
// a fresh zero page with the same protection behind.
void MoveVirtual(struct System *s, i64 from, i64 to, i64 size, bool keep) {
  i64 v, run, next;
  unassert(!HasLinearMapping());
  for (v = from; v < from + size;) {
    if (!FindLeafPte(s, v, &next)) {
      v = next;
      continue;
    }
    if (!(LoadLeafPte(s, v) & PAGE_V)) {
      v += 4096;
      continue;
    }
    for (run = v + 4096; run < from + size && (LoadLeafPte(s, run) & PAGE_V);
         run += 4096) {
    }
    unassert(!FreeVirtual(s, to + (v - from), run - v));
    MoveRun(s, v, to + (v - from), run - v, keep);
    if (s->lockedcount) {  // a lock goes with its pages
      for (i64 x = v; x < run; x += 4096) {
        if (!CountLocked(s, x, x + 4096)) continue;
        SetLocked(s, x, x + 4096, false);
        SetLocked(s, x - from + to, x - from + to + 4096, true);
      }
    }
    v = run;
  }
}

int GetProtection(u64 key) {
  int prot = 0;
  if ((key & (PAGE_U | PAGE_WONLY)) == PAGE_U) prot |= PROT_READ;
  if (key & PAGE_RW) prot |= PROT_WRITE;
  if (!(key & PAGE_XD)) prot |= PROT_EXEC;
  return prot;
}

u64 SetProtection(int prot) {
  u64 key = 0;
  if (prot & PROT_READ) key |= PAGE_U;
  if (prot & PROT_WRITE) key |= PAGE_RW | PAGE_U;
  if ((prot & (PROT_READ | PROT_WRITE)) == PROT_WRITE) key |= PAGE_WONLY;
  if (~prot & PROT_EXEC) key |= PAGE_XD;
  return key;
}

bool IsFullyMapped(struct System *s, i64 virt, i64 size) {
  u8 *mi;
  u64 pt;
  i64 ti, end, level;
  for (end = virt + size;;) {
    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {
      ti = (virt >> level) & 511;
      mi = GetPageAddress(s, pt, level == 39) + ti * 8;
      pt = LoadPte(mi);
      if (level > 12) {
        if (!(pt & PAGE_V)) {
          return false;
        }
        continue;
      }
      for (;;) {
        if (!(pt & PAGE_V)) {
          return false;
        }
        if ((virt += 4096) >= end) {
          return true;
        }
        if (++ti == 512) break;
        pt = LoadPte((mi += 8));
      }
    }
  }
}

bool IsFullyUnmapped(struct System *s, i64 virt, i64 size) {
  u8 *mi;
  i64 end;
  u64 i, pt;
  for (end = virt + size; virt < end; virt += (u64)1 << i) {
    for (pt = s->cr3, i = 39;; i -= 9) {
      mi = GetPageAddress(s, pt, i == 39) + ((virt >> i) & 511) * 8;
      pt = LoadPte(mi);
      if (!(pt & PAGE_V)) {
        break;
      } else if (i == 12) {
        return false;
      }
    }
  }
  return true;
}

// Tells if [virt, virt + size) holds a page shared with a file whose descriptor
// was not open for writing, which mprotect() must not make writable.
static bool HasReadonlyShare(struct System *s, i64 virt, i64 size) {
  u64 pt;
  i64 v;
  struct Dll *e;
  struct FileMap *fm;
  for (e = dll_first(s->filemaps); e; e = dll_next(s->filemaps, e)) {
    fm = FILEMAP_CONTAINER(e);
    if (!fm->readonly) continue;
    for (v = MAX(virt & -4096, fm->virt);
         v < MIN(virt + size, fm->virt + fm->size); v += 4096) {
      pt = LoadLeafPte(s, v);
      if ((pt & PAGE_V) && (pt & PAGE_FILE) && GetFileMap(s, v) == fm) {
        return true;
      }
    }
  }
  return false;
}

// Makes the shared pages of [virt, virt + size) writable on the host, with one
// call for each run that is contiguous there.
static int WidenShares(struct System *s, i64 virt, i64 size) {
  u64 pt;
  i64 v, end = virt + size;
  u8 *real, *base, *run = 0;
  size_t n = 0;
  for (v = virt & -4096;; v += 4096) {
    pt = v < end ? LoadLeafPte(s, v) : 0;
    real = 0;
    if ((pt & PAGE_V) && IsSharedPte(pt)) {
      real = (u8 *)(uintptr_t)(pt & PAGE_TA);
    }
    if (n && real != run + n) {
      base = (u8 *)ROUNDDOWN((uintptr_t)run, FLAG_pagesize);
      if (Mprotect(base, ROUNDUP(run + n - base, FLAG_pagesize),
                   PROT_READ | PROT_WRITE, "shared")) {
        LOGF("mprotect(%p, %#zx) of shared pages failed: %s", (void *)run, n,
             DescribeHostErrno(errno));
        return -1;
      }
      n = 0;
    }
    if (v >= end) return 0;
    if (real) {
      if (!n) run = real;
      n += 4096;
    }
  }
}

int ProtectVirtual(struct System *s, i64 virt, i64 size, int prot,
                   bool hostonly) {
  int rc;
  int sysprot;
  u8 *mi, *real;
  u64 pt, pt2, key;
  long i, pagesize;
  i64 a, b, ti, end, level, orig_virt;
  bool executable_code_was_made_non_executable;
  struct ContiguousMemoryRanges ranges;
  MEM_LOGF("protecting virtual [%#" PRIx64 ",%#" PRIx64 ") w/ %s", virt,
           virt + size, DescribeProt(prot));
  orig_virt = virt;
  (void)orig_virt;
  pagesize = FLAG_pagesize;
  if (!IsValidAddrSize(virt, size)) {
    return einval();
  }
  if (!IsFullyMapped(s, virt, size)) {
    LOGF("mprotect(%#" PRIx64 ", %#" PRIx64 ") interval has unmapped pages",
         virt, size);
    return enomem();
  }
  if (!hostonly && (prot & PROT_WRITE) && HasReadonlyShare(s, virt, size)) {
    errno = EACCES;
    return -1;
  }
  // Without a linear mapping the page table enforces the guest's protection. The
  // host has to follow only where more access is asked for, and before the page
  // table allows it. Taking access away there would fault a store under way.
  if (!HasLinearMapping() && (prot & PROT_WRITE) &&
      WidenShares(s, virt, size)) {
    return -1;
  }
  key = SetProtection(prot);
  sysprot = DetermineHostProtection(prot);
  // in linear mode, the guest might try to do something like
  // set a 4096 byte guard page to PROT_NONE at the bottom of
  // its 64kb stack. if the host operating system has a 64 kb
  // page size, then that would be bad. we can't satisfy prot
  // unless the guest takes the page size into consideration.
  if (HasLinearMapping() &&
      (virt - ROUNDDOWN(virt, pagesize) >= 4096 ||
       ROUNDUP(virt + size, pagesize) - (virt + size) >= 4096)) {
    unassert(!hostonly);  // caller should know better
    sysprot = PROT_READ | PROT_WRITE;
  }
  memset(&ranges, 0, sizeof(ranges));
  executable_code_was_made_non_executable = false;
  for (rc = 0, end = virt + size;;) {
    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {
      ti = (virt >> level) & 511;
      mi = GetPageAddress(s, pt, level == 39) + ti * 8;
      pt = LoadPte(mi);
      if (level > 12) {
        if (!(pt & PAGE_V)) {
          goto MemoryDisappeared;
        }
        continue;
      }
      for (;;) {
        if (!(pt & PAGE_V)) {
          goto MemoryDisappeared;
        }
        if (HasLinearMapping() && (pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
                                      (PAGE_HOST | PAGE_MAP)) {
          AddPageToRanges(&ranges, virt, end);
        } else if (HasLinearMapping() && IsSharedPte(pt)) {
          real = (u8 *)ROUNDDOWN((uintptr_t)(pt & PAGE_TA), pagesize);
          if (Mprotect(real, pagesize, sysprot, "mug")) {
            LOGF("mprotect(pt=%#" PRIx64
                 ", real=%p, size=%#lx, prot=%d) failed: %s",
                 pt, real, pagesize, prot, DescribeHostErrno(errno));
            rc = -1;
          }
        }
        if (!hostonly) {
          for (;;) {
            pt2 = (pt & ~PAGE_PROT) | key;
            if (s->abi != A64OsAbi() && (pt & PAGE_DISK) &&
                !(pt & PAGE_RSRV) && (key & PAGE_RW)) {
              pt2 |= PAGE_COW;  // see LoadFilePage
            }
            if (CasPte(mi, pt, pt2)) break;
            pt = LoadPte(mi);
            if (!(pt & PAGE_V)) {
              goto MemoryDisappeared;
            }
          }
#ifdef BLINK_A64
          if (s->abi == A64OsAbi()) {
            AccountVma(s, pt, -1);
            AccountVma(s, pt2, 1);
          }
#endif
          // check for exec -> non-exec
          if (!(pt & PAGE_XD) && (pt2 & PAGE_XD) && !(pt & PAGE_RSRV)) {
            executable_code_was_made_non_executable = true;
#ifdef HAVE_JIT
            if (!IsJitDisabled(&s->jit)) {
              ResetJitPage(&s->jit, virt);
            }
#endif
          }
        }
        if ((virt += 4096) >= end) {
          goto FinishedCrawling;
        }
        if (++ti == 512) break;
        pt = LoadPte((mi += 8));
      }
    }
  }
FinishedCrawling:
  if (HasLinearMapping()) {
    for (i = 0; i < ranges.i; ++i) {
      a = ROUNDDOWN(ranges.p[i].a, pagesize);
      b = ranges.p[i].b;
      if (Mprotect(ToHost(a), b - a, sysprot, "linear")) {
        LOGF("failed to %s subrange"
             " [%" PRIx64 ",%" PRIx64 ") within requested range"
             " [%" PRIx64 ",%" PRIx64 "): %s",
             "mprotect", a, b, orig_virt, orig_virt + size,
             DescribeHostErrno(errno));
        rc = -1;
      }
    }
    free(ranges.p);
  }
  if (!hostonly) {
#ifndef DISABLE_JIT
    if (HasLinearMapping() && !IsJitDisabled(&s->jit)) {
      ProtectRwxMemory(s, rc, orig_virt, size, pagesize, prot);
    }
#endif
    InvalidateRange(s, orig_virt, size, true,
                    executable_code_was_made_non_executable);
  }
  return rc;
MemoryDisappeared:
  // mprotect() doesn't lock pages, so a race condition can
  // occur if the guest fiendishly munmaps this memory from
  // a different thread. in that case, the main thing we do
  // care about is not crashing. therefore it should not be
  // too concerning that this failure could occur after the
  // address space has been mutated.
  if (HasLinearMapping()) {
    free(ranges.p);
  }
  return enomem();
}

int SyncVirtual(struct System *s, i64 virt, i64 size, int sysflags) {
  int rc;
  u8 *mi;
  u64 pt;
  i64 orig_virt;
  i64 ti, end, level;
  long i, skew, pagesize;
  struct ContiguousMemoryRanges ranges;
  if (!IsValidAddrSize(virt, size)) {
    return einval();
  }
  orig_virt = virt;
  (void)orig_virt;
  pagesize = FLAG_pagesize;
  if (HasLinearMapping() && (skew = virt & (pagesize - 1))) {
    size += skew;
    virt -= skew;
  }
  if (!IsFullyMapped(s, virt, size)) {
    LOGF("mprotect(%#" PRIx64 ", %#" PRIx64 ") interval has unmapped pages",
         virt, size);
    return enomem();
  }
  memset(&ranges, 0, sizeof(ranges));
  for (rc = 0, end = virt + size;;) {
    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {
      ti = (virt >> level) & 511;
      mi = GetPageAddress(s, pt, level == 39) + ti * 8;
      pt = LoadPte(mi);
      if (level > 12) {
        if (!(pt & PAGE_V)) {
          goto MemoryDisappeared;
        }
        continue;
      }
      for (;;) {
        if (!(pt & PAGE_V)) {
          goto MemoryDisappeared;
        }
        if (HasLinearMapping() && (pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
                                      (PAGE_HOST | PAGE_MAP)) {
          AddPageToRanges(&ranges, virt, end);
        } else if ((pt & (PAGE_HOST | PAGE_MAP | PAGE_MUG)) ==
                   (PAGE_HOST | PAGE_MAP | PAGE_MUG)) {
          uintptr_t real = pt & PAGE_TA;
          uintptr_t page = ROUNDDOWN(real, pagesize);
          long lilsize = (real - page) + MIN(4096, end - virt);
          if (Msync((void *)page, lilsize, sysflags, "mug")) {
            LOGF("msync(%p [pt=%#" PRIx64
                 "], size=%#lx, flags=%d) failed: %s\n%s",
                 (void *)page, pt, pagesize, sysflags, DescribeHostErrno(errno),
                 FormatPml4t(g_machine));
            rc = -1;
          }
        }
        if ((virt += 4096) >= end) {
          goto FinishedCrawling;
        }
        if (++ti == 512) break;
        pt = LoadPte((mi += 8));
      }
    }
  }
FinishedCrawling:
  if (HasLinearMapping()) {
    for (i = 0; i < ranges.i; ++i) {
      if (Msync(ToHost(ranges.p[i].a), ranges.p[i].b - ranges.p[i].a, sysflags,
                "linear")) {
        LOGF("failed to %s subrange"
             " [%" PRIx64 ",%" PRIx64 ") within requested range"
             " [%" PRIx64 ",%" PRIx64 "): %s",
             "msync", ranges.p[i].a, ranges.p[i].b, orig_virt, orig_virt + size,
             DescribeHostErrno(errno));
        rc = -1;
      }
    }
    free(ranges.p);
  }
  return rc;
MemoryDisappeared:
  if (HasLinearMapping()) {
    free(ranges.p);
  }
  return enomem();
}

// @asyncsignalsafe
static i64 FindGuestAddr(struct System *s, uintptr_t hp, u64 pt, long lvl,
                         u64 *out_pte) {
  u8 *mi;
  i64 res;
  u64 pte, i;
  if ((mi = GetPageAddress(s, pt, lvl == 1))) {
    for (i = 0; i < 512; ++i) {
      if ((pte = LoadPte(mi + i * 8)) & PAGE_V) {
        if (lvl == 4) {
          if ((pte & PAGE_HOST) && (pte & PAGE_TA) == hp) {
            if (out_pte) {
              *out_pte = pte;
            }
            return i << 39;
          }
        } else if ((res = FindGuestAddr(s, hp, pte, lvl + 1, out_pte)) != -1) {
          return i << 39 | res >> 9;
        }
      }
    }
  }
  return -1;
}

// Reverse maps real host address to virtual guest address if exists.
// On failure the host address is returned and zero is stored in pte.
// @asyncsignalsafe
i64 ConvertHostToGuestAddress(struct System *s, void *ha, u64 *out_pte) {
  i64 g48;
  uintptr_t base;
  if (out_pte) *out_pte = 0;
  if (s->mode.omode != XED_MODE_LONG &&
      (!(s->cr0 & CR0_PG) || s->mode.genmode == XED_GEN_MODE_REAL)) {
    return (uintptr_t)ha;
  }
  if ((uintptr_t)ha < kNullSize) return (uintptr_t)ha;
  if (HasLinearMapping() && !out_pte) return ToGuest(ha);
  base = (uintptr_t)ha & -4096;
  if ((g48 = FindGuestAddr(s, base, s->cr3, 1, out_pte)) != -1) {
    return ((i64)((u64)g48 << 16) >> 16) | ((uintptr_t)ha & 4095);
  } else {
    return (uintptr_t)ha;
  }
}
