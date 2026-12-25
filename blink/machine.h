#ifndef BLINK_MACHINE_H_
#define BLINK_MACHINE_H_
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>

#include "blink/atomic.h"
#include "blink/builtin.h"
#include "blink/bus.h"
#include "blink/dll.h"
#include "blink/elf.h"
#include "blink/fds.h"
#include "blink/jit.h"
#include "blink/linux.h"
#include "blink/log.h"
#include "blink/thread.h"
#include "blink/tsan.h"
#include "blink/tunables.h"
#include "blink/x86.h"

#define kArgRde   1
#define kArgDisp  2
#define kArgUimm0 3
#define kArgArg   4

#define kOpNormal      0
#define kOpBranching   1
#define kOpPrecious    2
#define kOpSerializing kOpPrecious

#define kMaxThreadIds 32768
#define kMinThreadId  262144

#define kInstructionBytes 40

#define kMachineExit                 256
#define kMachineHalt                 -1
#define kMachineDecodeError          -2
#define kMachineUndefinedInstruction -3
#define kMachineSegmentationFault    -4
#define kMachineEscape               -5
#define kMachineDivideError          -6
#define kMachineFpuException         -7
#define kMachineProtectionFault      -8
#define kMachineSimdException        -9
#define kMachineExitTrap             -10
#define kMachineFatalSystemSignal    -11
#define kMachineAlignmentFault      -12

#define CR0_PE 0x01        // protected mode enabled
#define CR0_MP 0x02        // monitor coprocessor
#define CR0_EM 0x04        // no x87 fpu present if set
#define CR0_TS 0x08        // task switched x87
#define CR0_ET 0x10        // extension type 287 or 387
#define CR0_NE 0x20        // enable x87 error reporting
#define CR0_WP 0x00010000  // write protect read-only pages @pl0
#define CR0_AM 0x00040000  // alignment mask
#define CR0_NW 0x20000000  // global write-through cache disable
#define CR0_CD 0x40000000  // global cache disable
#define CR0_PG 0x80000000  // paging enabled

/* Long Mode Paging
   @see Intel Manual V.3A §4.1 §4.5
                                       IsValid (ignored on CR3) V┐
  ┌XD:No Inst. Fetches (if NXE)   IsWritable (ignored on CR3) RW┐│
  │                                 Permit User-Mode Access - u┐││
  │                             Page-level Write-Through - PWT┐│││
  │                            Page-level Cache Disable - PCD┐││││
  │                          Set if has been read - Accessed┐│││││
  │                         Set if has been written - Dirty┐││││││
  │           IsPage 2MB/1GB (if PDPTE/PDE) or PAT (if PT)┐│││││││
  │                (If this maps page and CR4.PGE) Global┐││││││││
  │      (If IsPage 2MB/1GB, see Intel V3A § 11.12) PAT  │││││││││
  │                                                  │   │││││││││
  │            ┌─────────────────────────────────────┤   │││││││││
  │  Must Be 0┐│ Next Page Table Address (!IsPage)   │   │││││││││
  │           │├─────────────────────────────────────┤   │││││││││
  │           ││ Physical Address 4KB                │   │││││││││
  │┌──┐┌─────┐│├────────────────────────────┐        │ign│││││││││
  ││PK││ ign │││ Physical Address 2MB       │        │┌┴┐│││││││││
  ││  ││     ││├───────────────────┐        │        ││ ││││││││││
  ││  ││     │││ Phys. Addr. 1GB   │        │        ││ ││││││││││
  ││  ││     │││                   │        │        ││ ││││││││││
  ───────────────────────────────────────────────────────────────*/
#define PAGE_V     0x0000000000000001  // valid
#define PAGE_RW    0x0000000000000002  // writeable
#define PAGE_U     0x0000000000000004  // permit ring3 access or read protect
// Neither x86 nor arm64 has a page that can be written but not read, so on
// Linux PROT_WRITE alone reads too, while maps still says "-w-". A leaf holds
// PAGE_U for the access and this bit for the report (firebox#6M6).
#define PAGE_WONLY 0x0000000000000040  // PROT_WRITE was asked for alone
#define PAGE_PROT  (PAGE_U | PAGE_RW | PAGE_WONLY | PAGE_XD)
#define PAGE_PS    0x0000000000000080  // IsPage (PDPTE/PDE) or PAT (PT)
#define PAGE_G     0x0000000000000100  // global
#define PAGE_RSRV  0x0000000000000200  // PAGE_TA bits havent been chosen yet
#define PAGE_HOST  0x0000000000000400  // PAGE_TA bits point to system memory
#define PAGE_MAP   0x0000000000000800  // PAGE_TA bits are a linear host mmap
#define PAGE_TA    0x0000fffffffff000  // bits used for host, or real address
#define PAGE_NOFORK 0x0001000000000000  // madvise(MADV_DONTFORK): absent in a fork child
#define PAGE_WIPE   0x0002000000000000  // madvise(MADV_WIPEONFORK): zero in a fork child
// Software MMU leaf metadata for arm64 procfs. PAGE_FILE alone also
// describes named anonymous mappings such as the initial stack.
#define PAGE_COLD  0x0004000000000000  // no resident guest page
#define PAGE_DISK  0x0008000000000000  // file-backed VMA (private ones on x86)
#define PAGE_COW   0x0000000000000008  // private file page written
#define PAGE_SEEN  0x0000000000000020  // cold page was read: the zero page
#define PAGE_STACK 0x0000000000000010  // main stack
#define PAGE_GROW  0x0010000000000000  // for future support of MAP_GROWSDOWN
#define PAGE_MUG   0x0020000000000000  // host page magic mapped individually
#define PAGE_FILE  0x0040000000000000  // page has tracking bit in s->filemap
#define PAGE_LOCK  0x0080000000000000  // a bit used to increment lock counts
#define PAGE_LOCKS 0x7f80000000000000  // a page can be locked by 255 threads
#define PAGE_XD    0x8000000000000000  // disable executing memory if bit set

#define kSegvBus 64  // in Machine::segvcode: SIGBUS, and the rest is its code

#define SREG_ES 0
#define SREG_CS 1
#define SREG_SS 2
#define SREG_DS 3
#define SREG_FS 4
#define SREG_GS 5

#define P                struct Machine *m, u64 rde, i64 disp, u64 uimm0
#define A                m, rde, disp, uimm0
#define DISPATCH_NOTHING m, 0, 0, 0

#define MACHINE_CONTAINER(e)  DLL_CONTAINER(struct Machine, elem, e)
#define FILEMAP_CONTAINER(e)  DLL_CONTAINER(struct FileMap, elem, e)
#define HOSTPAGE_CONTAINER(e) DLL_CONTAINER(struct HostPage, elem, e)

#if defined(NOLINEAR) || defined(__SANITIZE_THREAD__) || \
    defined(__CYGWIN__) || defined(__NetBSD__) || defined(__COSMOPOLITAN__)
#define CanHaveLinearMemory() false
#else
#define CanHaveLinearMemory() CAN_64BIT
#endif

#ifdef HAVE_JIT
#define IsMakingPath(m) m->path.jb
#else
#define IsMakingPath(m) 0
#endif

#define HasLinearMapping() (CanHaveLinearMemory() && !FLAG_nolinear)

// firebox#TC6: a u64 that other threads change too, atomic wherever the host
// has a 64-bit atomic. The question used to be CAN_64BIT, which wasm32 fails
// although it has i64.atomic.*, so there a thread's pending signals were a
// plain load and store: SIG_IGN on one signal rewrites every thread's set
// (DropPendingSignal), and a signal another thread's host handler queued in
// between was lost, or one just discarded came back.
#if BUS_ATOMIC64
#define _Atomicish(t) _Atomic(t)
#else
#define _Atomicish(t) t
#endif

MICRO_OP_SAFE u8 *ToHost(i64 v) {
  return (u8 *)(uintptr_t)(v + kSkew);
}

static inline i64 ToGuest(void *r) {
  i64 v = (uintptr_t)r - kSkew;
  return v;
}

struct Dis;
struct Machine;
typedef void (*nexgen32e_f)(P);

struct FreeList {
  int n;
  void **p;
};

struct HostPage {
  u8 *page;
  struct HostPage *next;
};

struct PageLock {
  i64 page;
  u8 *pslot;
  int sysdepth;
};

struct SmcQueue {
  i64 p[kSmcQueueSize];
};

struct PageLocks {
  int i, n;
  struct PageLock *p;
};

struct MappedFile;

struct FileMap {
  u64 id;           // no two maps of a process ever share one
  struct MappedFile *file;  // what a private map loads its pages from
  struct MappedFile *shown; // a shared map's file, asked for its size only
  i64 end;          // shared: no page from here on was ever handed out
  u64 device, inode;
  i64 virt;         // start address of map
  i64 size;         // bytes originally mapped
  u64 pages;        // population count of present
  i64 offset;       // file offset (-1 if descriptive)
  char *path;       // duplicated (owned) pointer to filename
  u64 *present;     // bitset of present pages in [virt,virt+size)
  bool readonly;    // shared, from a descriptor not open for writing
  struct Dll elem;  // see System::filemaps
};

struct MachineFpu {
#ifndef DISABLE_X87
  double st[8];
  u32 sw;
  int tw;
  int op;
  i64 ip;
#endif
  u32 cw;
  i64 dp;
};

struct MachineMemstat {
  long tables;
  long reserved;
  long committed;
};

// Segment descriptor cache
// @see Intel Manual V3A §3.4.3
// Currently only the base address for each segment register is maintained;
// a full implementation will also cache its limit & access rights
struct DescriptorCache {
  u16 sel;   // visible selector value (or paragraph value in real mode)
  u64 base;  // base linear address
};

struct MachineState {
  u64 ip;
  struct DescriptorCache cs;
  struct DescriptorCache ss;
  struct DescriptorCache es;
  struct DescriptorCache ds;
  struct DescriptorCache fs;
  struct DescriptorCache gs;
  u8 weg[16][8];
  u8 xmm[16][16];
  u32 mxcsr;
  struct MachineFpu fpu;
  struct MachineMemstat memstat;
};

/* Firebox ELF-perf Phase 1 — libc thunk routing.  One table per System
 * (per-process). Populated by FbxThunksRegisterFromElf() during LoadElf;
 * consulted by ExecuteInstruction/JitlessDispatch via FbxThunksMaybeDispatch.
 * Definitions live in blink/thunks.h (which depends on this header);
 * machine.h forward-declares struct FbxThunks so System can embed it. */
/* Capacity grows alongside the registry in blink/thunks.c.  Phase 1 sized at
 * 5 (memcpy/memset/strlen/memcmp/strcmp); Phase 2 batch-2 adds 5 more
 * (memchr/strchr/strncmp/strcpy/strncpy) — bump to 10; Phase 2 batch-3 adds
 * 5 more (strnlen/strcasecmp/strncasecmp/strstr/memmove) — bump to 15.
 * Phase 1 EXHAUSTIVE SWEEP (#564) adds the remaining bounded CPU-hot libc
 * surface (strrchr/strspn/strcspn/strpbrk/strtok_r/strdup/strndup/memrchr
 * + strcmp fingerprint), 9 new fingerprint-path thunks — bump to 25 with
 * a modest safety headroom for the next surface that's discovered.  Keep
 * the slack (matrix on top of registry size) small: the dispatch path walks
 * the table linearly and a fat array hurts the cache footprint of the cold
 * lookup. */
#define FBX_MAX_THUNKS 25
struct FbxThunkEntry {
  u64 pc;
  void (*trampoline)(struct Machine *);
  const char *name;
};
struct FbxThunks {
  int count;
  u64 min_pc;
  u64 max_pc;
  struct FbxThunkEntry entries[FBX_MAX_THUNKS];
};

/* Firebox ELF-perf Phase 2 Tier 1 — threaded-code cache.  See
 * blink/threadedcode.h for the full design + Q1-Q6 verdicts.
 *
 * Embedded by value into `struct System` so NewSystem's memset
 * zero-initialises it (matches FbxThunks); FbxTcInit allocates the
 * bucket array lazily on first dispatch.  The hash bucket array and
 * each block's `entries[]` are heap allocations owned by this struct;
 * FbxTcReset frees them. */
struct FbxTcBlock;         /* defined in blink/threadedcode.h */
struct FbxT2MachineState;  /* defined in blink/threadedcode.h (firebox#HYS) */
struct FbxTcCacheState {
  struct FbxTcBlock **buckets; /* nbuckets pointers; NULL when uninit */
  u32 nbuckets;                /* power of two for cheap masking */
  u32 block_count;             /* total live blocks */
  u32 entry_count;             /* total live entries (for memory cap) */
  u32 entry_cap;               /* 0 disables the cap */
  u8 enabled;                  /* 0 = TC disabled (FIREBOX_TC=0) */
  u8 initialised;              /* 1 once FbxTcInit ran */
  /* firebox#HYS — TC generation counter.  Bumped by FbxTcReset (and so by
   * FbxTcInvalidate) every time the block cache is emptied.  (Since #P0V the
   * cache and this counter are per Machine; the reasoning below is from when
   * they were per System.)  Each Machine's
   * per-instance Tier-2 map (`m->fbx_t2`) records the epoch it was populated
   * under and drops itself lazily, on its OWN next dispatch, when the epoch
   * no longer matches.  This is the epoch half of the RCU mitigation the
   * FbxTcInvalidate TODO already proposes, and it exists here because
   * FbxTcReset cannot walk `sys->machines` to clean peer maps eagerly:
   * FreeSystem destroys `machines_lock` BEFORE calling FbxTcReset, so taking
   * that lock there is use-after-destroy.  Lazy + self-owned needs no lock. */
  _Atomic(u32) epoch;
};

struct Elf {
  char *prog;
  char *exe; /* absolute path of prog: the guest's /proc/self/exe (#J1B) */
  char *execfn;
  char *interpreter;
  i64 base;
  i64 aslr;
  u8 rng[16];
  i64 at_base;
  i64 at_phdr;
  i64 at_phent;
  i64 at_entry;
  i64 at_phnum;
};

struct OpCache {
  u8 stash[16];   // for memory ops that overlap page
  u64 codevirt;   // current rip page in guest memory
  u8 *codehost;   // current rip page in host memory
  u32 stashsize;  // for writes that overlap page
  bool writable;
  _Atomic(bool) invalidated;
  u64 icache[512][kInstructionBytes / 8];
};

struct OsAction {
  u64 handler, flags, restorer, mask;
};

#ifdef BLINK_A64
#include "os_iface.h"
#endif

struct LockedRange {
  i64 a, b;
};

struct System {
#ifdef BLINK_A64
  u64 auxv[48];
  size_t auxv_size;
  char *cmdline;  // argv as exec laid it out, each string with its NUL
  size_t cmdline_size;
  u64 sigreturn_pc;
  pthread_mutex_t arm_lock;
  u64 arm_flushes;  // by arm_lock: how often the core had to forget pages
  long vm_data, vm_stack, vm_exec, vm_peak;  // mmap_lock, in guest pages
  _Atomic(long) resident[3];  // anonymous, file, shared anonymous
#endif
  struct XedMachineMode mode;
  bool dlab;
  bool isfork;
  bool exited;
  bool loaded;
  bool iscosmo;
  bool trapexit;
  bool brkchanged;
  bool forkadvised;  // some page ever carried PAGE_NOFORK or PAGE_WIPE
  _Atomic(bool) killer;
  u16 gdt_limit;
  u16 idt_limit;
  int exitcode;
  u32 efer;
  int pid;
  unsigned next_tid;
  u8 *real;
  u64 gdt_base;
  u64 idt_base;
  u64 cr0;
  u64 cr2;
  u64 cr3;
  u64 cr4;
  i64 brk;
  i64 automap;
  i64 memchurn;
  i64 codestart;
  long codesize;
  _Atomic(long) rss;
  _Atomic(long) vss;
  struct LockedRange *locked;  // mlock(): sorted, apart, never touching
  int lockedcount, lockedspace;
  int lockfuture;  // mlockall(MCL_FUTURE): what is mapped from now on, too
  struct Dis *dis;
  struct Dll *filemaps;  // changed with mmap_lock and filemaps_lock held
  u64 filemap_ids;
  u64 mappedfiles;  // how many handles there were (filemaps_lock)
  struct MachineMemstat memstat;
  struct Dll *machines;
  uintptr_t ender;
  struct Jit jit;
  struct Fds fds;
  struct Elf elf;
  struct FbxThunks thunks;  /* Firebox Phase-1 libc thunk routing (see thunks.h) */
  sigset_t exec_sigmask;
  struct OsAction hands[64];
  u64 blinksigs;  // signals blink itself handles
  struct rlimit_linux rlim[RLIM_NLIMITS_LINUX];
  u64 dflcaught;    // SIG_DFL signals the host hands to Blink (sig_lock)
#ifdef HAVE_THREADS
  pthread_cond_t machines_cond;
  pthread_mutex_t machines_lock;
  pthread_cond_t pagelocks_cond;
  pthread_mutex_t pagelocks_lock;
  pthread_mutex_t exec_lock;
  pthread_mutex_t sig_lock;
  pthread_mutex_t mmap_lock;
  pthread_mutex_t filemaps_lock;
#endif
  void (*onfilemap)(struct System *, struct FileMap *);
  void (*onsymbols)(struct System *);
  void (*onbinbase)(struct Machine *);
  void (*onlongbranch)(struct Machine *);
  void (*onromwriteattempt)(struct Machine *, u8 *);
  int (*exec)(char *, char *, char **, char **);
  void (*redraw)(bool);
  const struct OsAbi *abi;
};

// Default segment selector values in non-metal mode, per Linux 5.9
#define USER_DS_LINUX 0x2b  // default selector for ss (N.B.)
#define USER_CS_LINUX 0x33  // default selector for cs

struct JitPath {
  int skip;
  int elements;
  u64 skew;
  i64 start;
  struct JitBlock *jb;
};

struct MachineTlb {
  i64 page;
  u64 entry;
};

struct Machine {                         //
  u64 ip;                                // instruction pointer
  u8 oplen;                              // length of operation
  struct XedMachineMode mode;            // [dup] XED_MACHINE_MODE_REAL etc.
  bool threaded;                         // must use synchronization
  _Atomic(bool) attention;               // signals main interpreter loop
  u32 flags;                             // x86 eflags register
  i64 stashaddr;                         // it's our page overlap buffer
  union {                                // GENERAL REGISTER FILE
    u64 align8_;                         //
    u8 beg[128];                         //
    u8 weg[16][8];                       //
    struct {                             //
      union {                            //
        u8 ax[8];                        // [vol] accumulator, result:1/2
        struct {                         //
          u8 al;                         // lo byte of ax
          u8 ah;                         // hi byte of ax
        };                               //
      };                                 //
      union {                            //
        u8 cx[8];                        // [vol] param:4/6
        struct {                         //
          u8 cl;                         // lo byte of cx
          u8 ch;                         // hi byte of cx
        };                               //
      };                                 //
      union {                            //
        u8 dx[8];                        // [vol] param:3/6, result:2/2
        struct {                         //
          u8 dl;                         // lo byte of dx
          u8 dh;                         // hi byte of dx
        };                               //
      };                                 //
      union {                            //
        u8 bx[8];                        // [sav] base index
        struct {                         //
          u8 bl;                         // lo byte of bx
          u8 bh;                         // hi byte of bx
        };                               //
      };                                 //
      u8 sp[8];                          // [sav] stack pointer
      u8 bp[8];                          // [sav] backtrace pointer
      u8 si[8];                          // [vol] param:2/6
      u8 di[8];                          // [vol] param:1/6
      u8 r8[8];                          // [vol] param:5/6
      u8 r9[8];                          // [vol] param:6/6
      u8 r10[8];                         // [vol]
      u8 r11[8];                         // [vol]
      u8 r12[8];                         // [sav]
      u8 r13[8];                         // [sav]
      u8 r14[8];                         // [sav]
      u8 r15[8];                         // [sav]
    };                                   //
  };                                     //
  _Alignas(16) u8 xmm[16][16];           // 128-BIT VECTOR REGISTER FILE
  struct XedDecodedInst *xedd;           // ->opcache->icache if non-jit
  i64 readaddr;                          // so tui can show memory reads
  i64 writeaddr;                         // so tui can show memory write
  i64 readsize;                          // bytes length of last read op
  i64 writesize;                         // byte length of last write op
  union {                                //
    struct DescriptorCache seg[8];       //
    struct {                             //
      struct DescriptorCache es;         // xtra segment (legacy / real)
      struct DescriptorCache cs;         // code segment (legacy / real)
      struct DescriptorCache ss;         // stak segment (legacy / real)
      struct DescriptorCache ds;         // data segment (legacy / real)
      struct DescriptorCache fs;         // thred-local segment register
      struct DescriptorCache gs;         // winple thread-local register
    };                                   //
  };                                     //
  struct MachineFpu fpu;                 // FLOATING-POINT REGISTER FILE
  u32 mxcsr;                             // SIMD status control register
  pthread_t thread;                      // POSIX thread of this machine
  struct FreeList freelist;              // to make system calls simpler
  struct PageLocks pagelocks;            // track page table entry locks
  struct JitPath path;                   // under construction jit route
  _Atomicish(u64) signals;               // [attention] pending delivery
  _Atomicish(u64) sigmask;               // signals that've been blocked
  i64 bofram[2];                         // helps debug bootloading code
  i64 faultaddr;                         // used for tui error reporting
  struct System *system;                 //
  int sysdepth;                          //
  _Atomic(bool) killed;                  // [attention] slay this thread
  _Atomic(bool) invalidated;             // the tlb must be flushed
  bool selfmodifying;                    // [attention] need usmc restore
  bool reserving;                        //
  bool insyscall;                        //
  bool nofault;                          //
  bool canhalt;                          //
  bool metal;                            //
  bool interrupted;                      //
  u64 sysnum;                            // the x86 call in progress (orig_rax)
  bool sigclaimed;                       // a handler waits for this call's exit
  bool claiming;                         // ConsumeSignal: find, leave pending
  bool restartable;                      // the call may run again (ERESTARTSYS)
  bool tempmask;                         // sigmask is a syscall's temporary
  u64 savedmask;                         // the caller's, for its handler frame
  bool traprdtsc;                        //
  bool trapcpuid;                        //
  char comm[16];                         // prctl(PR_SET_NAME), per thread
  bool boop;                             //
  i8 trapno;                             //
  i8 segvcode;                           // kSegvBus is set for a SIGBUS
  struct MachineTlb tlb[32];             //
  sigjmp_buf onhalt;                     //
#ifdef BLINK_A64
  A64State arm;
  u64 esr;
  u64 svc_x0;                            // x0 on entry to the current service
#endif
  struct sigaltstack_linux sigaltstack;  //
  i64 robust_list;                       //
  i64 ctid;                              //
  int tid;                               //
  sigset_t spawn_sigmask;                //
  struct Dll elem;                       //
  struct SmcQueue smcqueue;              //
  /* firebox#HYS: PER-INSTANCE Tier 2 dispatch state.  A `t2_funcref` is an
   * index into `__indirect_function_table`, which is per WASM INSTANCE GROUP
   * (wasmer linker.rs: "the indirect function table is PER instance group").
   * It used to live on `struct FbxTcBlock`, i.e. in `sys->tc`, which every
   * thread of the process shares — so a spawned thread read an index minted
   * against another instance's table and `call_indirect`ed past the end of
   * its own.  `struct Machine` is per-thread and a spawned thread gets a
   * fresh instance, so this is the correct home.  Owned by this Machine;
   * allocated lazily on the first hot block, freed in FreeMachineUnlocked.
   * NewMachine explicitly clears it after the parent memcpy — inheriting the
   * parent's map would reinstate the exact defect for fork() and
   * pthread_create() alike. */
  struct FbxT2MachineState *fbx_t2;      //
  /* firebox#P0V: this thread's threaded-code cache (see threadedcode.h).
   * It was one cache per System, shared by every thread with no lock: a
   * thread inserting a block raced another's insert, and each thread that
   * saw an icache invalidation freed every block while its peers were still
   * executing them, which corrupted Blink's heap under a multithreaded JIT
   * guest (Claude Code's Bun). Owned by this Machine alone; NewMachine
   * clears it after the parent memcpy and FreeMachineUnlocked frees it. */
  struct FbxTcCacheState tc;             //
  struct OpCache opcache[1];             //
};                                       //

extern _Thread_local siginfo_t g_siginfo;
extern _Thread_local struct Machine *g_machine;
extern const nexgen32e_f kConvert[3];
extern const nexgen32e_f kSax[3];

struct System *NewSystem(struct XedMachineMode);
void FreeSystem(struct System *);
void SetMachineMode(struct Machine *, struct XedMachineMode);
struct Machine *NewMachine(struct System *, struct Machine *);
i64 AreAllPagesUnlocked(struct System *) nosideeffect;
bool IsOrphan(struct Machine *) nosideeffect;
int CountOtherMachines(struct System *);
bool IsMappedFileFd(struct System *, int, int *);
_Noreturn void Blink(struct Machine *);
_Noreturn void Actor(struct Machine *);
void Jitter(P, const char *, ...);
void FreeMachine(struct Machine *);
void InvalidateSystem(struct System *, bool, bool);
void InvalidateRange(struct System *, i64, i64, bool, bool);
void RemoveOtherThreads(struct System *);
void LockHostPages(void);
void LockRdrand(void);
void UnlockRdrand(void);
void LockFdEvents(void);
void UnlockFdEvents(void);
void UnlockHostPages(void);
void KillOtherThreads(struct System *);
void ResetCpu(struct Machine *);
void ResetTlb(struct Machine *);
void CollectGarbage(struct Machine *, size_t);
void ResetInstructionCache(struct Machine *);
nexgen32e_f GetOp(long);
void LoadInstruction(struct Machine *, u64);
int LoadInstruction2(struct Machine *, u64);
void ExecuteInstruction(struct Machine *);
void FbxInterpretOne(struct Machine *);
u64 AllocatePageTable(struct System *);
// A page of a private file mapping that is not in memory. It is loaded when
// it is first touched. With PAGE_HOST it was in memory before, and its host
// page is still there to load it into again.
static inline bool IsUnloadedPte(u64 pt) {
  return (pt & (PAGE_RSRV | PAGE_DISK | PAGE_MAP | PAGE_MUG)) ==
         (PAGE_RSRV | PAGE_DISK);
}
bool LoadFilePage(struct Machine *, i64);
i64 FileBeforeWrite(struct System *, int);
void FileWritten(struct System *, int, i64, i64, i64);
void LockMappedFiles(struct System *);
void UnlockMappedFiles(struct System *);
bool LockSharedPage(struct System *, i64);
void FileMayHaveShrunk(struct System *, int);
u64 AllocateAnonymousPage(struct System *);
void FreeAnonymousPage(struct System *, u8 *);
u64 FindPageTableEntry(struct Machine *, u64);
#ifdef BLINK_A64
u64 FindGuestPage(struct Machine *, u64, u64, u64);
static inline int ResidentKind(u64 pt) {
  if (pt & PAGE_DISK) return (pt & PAGE_COW) ? 0 : 1;
  return pt & PAGE_MUG ? 2 : 0;
}
struct Buffer;
void GuestSmaps(struct System *, struct Buffer *, bool);
bool IsMappedAbove(struct System *, i64);
#endif
bool CheckMemoryInvariants(struct System *) nosideeffect dontdiscard;
i64 ReserveVirtual(struct System *, i64, i64, u64, int, i64, bool, bool);
char *FormatPml4t(struct Machine *);
i64 FindVirtual(struct System *, i64, i64);
int FreeVirtual(struct System *, i64, i64);
void ReleaseSharedFiles(struct System *);
int AdviseVirtual(struct System *, i64, i64, int);
void ApplyForkAdvice(struct Machine *);
#define kVmaNone   -1  // what GetVmaKind() says a mapping is backed by
#define kVmaAnon   0   // private anonymous memory
#define kVmaFile   1   // a private file mapping
#define kVmaShared 2   // MAP_SHARED, of a file or anonymous
#define kVmaLinear 3   // a linear-mode host mapping (any of the above)
u64 LoadLeafPte(struct System *, i64);
int GetVmaKind(struct System *, i64);
i64 GetVmaEnd(struct System *, i64, i64);
void MoveVirtual(struct System *, i64, i64, i64, bool);
void CleanseMemory(struct System *, size_t);
void LoadArgv(struct Machine *, char *, char *, char **, char **, u8[16]);
_Noreturn void HaltMachine(struct Machine *, int);
_Noreturn void RaiseDivideError(struct Machine *);
_Noreturn void ThrowSegmentationFault(struct Machine *, i64);
_Noreturn void ThrowProtectionFault(struct Machine *);
_Noreturn void OpUdImpl(struct Machine *);
_Noreturn void OpUd(P);
void OpHlt(P);
void JitlessDispatch(P);
void RestoreIp(struct Machine *);
void CheckForSignals(struct Machine *);
void UnlockRobustFutexes(struct Machine *);
void *AddToFreeList(struct Machine *, void *);

bool IsValidAddrSize(i64, i64) pureconst;
char **CopyStrList(struct Machine *, i64);
char *CopyStr(struct Machine *, i64);
char *LoadStr(struct Machine *, i64);
void *Schlep(struct Machine *, i64, size_t, u64, u64);
void *SchlepR(struct Machine *, i64, size_t);
void *SchlepW(struct Machine *, i64, size_t);
void *SchlepRW(struct Machine *, i64, size_t);
bool IsValidMemory(struct Machine *, i64, i64, int);
int RegisterMemory(struct Machine *, i64, void *, size_t);
i64 ConvertHostToGuestAddress(struct System *, void *, u64 *);
u8 *GetPageAddress(struct System *, u64, bool);
u8 *GetHostAddress(struct Machine *, u64, long);
u8 *AccessRam(struct Machine *, i64, size_t, void *[2], u8 *, bool);
u8 *BeginLoadStore(struct Machine *, i64, size_t, void *[2], u8 *);
u8 *BeginStore(struct Machine *, i64, size_t, void *[2], u8 *);
u8 *BeginStoreNp(struct Machine *, i64, size_t, void *[2], u8 *);
int GetFileDescriptorLimit(struct System *);
bool HasPageLock(const struct Machine *, i64) nosideeffect;
void CollectPageLocks(struct Machine *);
u8 *LookupAddress(struct Machine *, i64);
u8 *LookupAddress2(struct Machine *, i64, u64, u64);
u8 *SpyAddress(struct Machine *, i64);
u8 *Load(struct Machine *, i64, size_t, u8 *);
u8 *MallocPage(void);
u8 *RealAddress(struct Machine *, i64);
u8 *ReserveAddress(struct Machine *, i64, size_t, bool);
u8 *ResolveAddress(struct Machine *, i64);
u8 *ResolveAddressWrite(struct Machine *, i64);
u8 *GetAddress(struct Machine *, i64);
void CommitStash(struct Machine *);
int CopyFromUser(struct Machine *, void *, i64, u64);
int CopyFromUserRead(struct Machine *, void *, i64, u64);
int CopyToUser(struct Machine *, i64, void *, u64);
int CopyToUserWrite(struct Machine *, i64, void *, u64);
void EndStore(struct Machine *, i64, size_t, void *[2], u8 *);
void EndStoreNp(struct Machine *, i64, size_t, void *[2], u8 *);
int GetDescriptor(struct Machine *, int, u64 *);
void ResetRam(struct Machine *);
void SetReadAddr(struct Machine *, i64, u32);
void SetWriteAddr(struct Machine *, i64, u32);
int SyncVirtual(struct System *, i64, i64, int);
int ProtectVirtual(struct System *, i64, i64, int, bool);
bool IsFullyMapped(struct System *, i64, i64);
bool IsFullyUnmapped(struct System *, i64, i64);
int GetProtection(u64);
u64 SetProtection(int);
int ClassifyOp(u64) pureconst;
void Terminate(P, void (*)(struct Machine *, u64));
long GetMaxRss(struct System *);
long GetMaxVss(struct System *);
long CountLocked(const struct System *, i64, i64);
void SetLocked(struct System *, i64, i64, bool);
void LockAllVirtual(struct System *);
bool MayLockMore(struct System *, u64);

void FlushSmcQueue(struct Machine *);
bool IsPageInSmcQueue(struct Machine *, i64);
void AddPageToSmcQueue(struct Machine *, i64);
i64 ProtectRwxMemory(struct System *, i64, i64, i64, long, int);
void HandleFatalSystemSignal(struct Machine *, const siginfo_t *);
bool IsSelfModifyingCodeSegfault(struct Machine *, const siginfo_t *);

int FixXnuSignal(struct Machine *, int, siginfo_t *);
int FixPpcSignal(struct Machine *, int, siginfo_t *);

void CountOp(long *);
void FastPush(struct Machine *, long);
void FastPop(struct Machine *, long);
void FastCall(struct Machine *, u64);
void FastCallAbs(u64, struct Machine *);
void FastJmp(struct Machine *, u64);
void FastJmpAbs(u64, struct Machine *);
void FastLeave(struct Machine *);
i64 PredictRet(struct Machine *, i64);

typedef void (*putreg64_f)(u64, struct Machine *);
extern const putreg64_f kPutReg64[16];

u64 Pick(u32, u64, u64);
typedef u32 (*cc_f)(struct Machine *);
extern const cc_f kConditionCode[16];

void Push(P, u64);
u64 Pop(P, u16);
void PopVq(P);
void PushVq(P);
int OpOut(struct Machine *, u16, u32);
u64 OpIn(struct Machine *, u16);

void OpBit(P);
void Op0fe(P);
void Op101(P);
void Op171(P);
void Op172(P);
void Op173(P);
void OpAaa(P);
void OpAad(P);
void OpAam(P);
void OpAas(P);
void OpAlub(P);
void OpAluw(P);
void OpAluwi(P);
void OpCallEq(P);
void OpCallJvds(P);
void OpCallf(P);
void OpCallfEq(P);
void OpCmpxchgEbAlGb(P);
void OpCmpxchgEvqpRaxGvqp(P);
void OpCpuid(P);
void OpCvt0f2a(P);
void OpCvt0f2d(P);
void OpCvt0f5a(P);
void OpCvt0f5b(P);
void OpCvt0fE6(P);
void OpCvtt0f2c(P);
void OpDaa(P);
void OpDas(P);
void OpDecEvqp(P);
void OpDivAlAhAxEbSigned(P);
void OpDivAlAhAxEbUnsigned(P);
void OpDivRdxRaxEvqpSigned(P);
void OpDivRdxRaxEvqpUnsigned(P);
void OpEnter(P);
void OpImulGvqpEvqp(P);
void OpImulGvqpEvqpImm(P);
void OpIncEvqp(P);
void OpJmpEq(P);
void OpLeave(P);
void OpMulAxAlEbSigned(P);
void OpMulAxAlEbUnsigned(P);
void OpMulRdxRaxEvqpSigned(P);
void OpMulRdxRaxEvqpUnsigned(P);
void OpNegEb(P);
void OpNegEvqp(P);
void OpNotEb(P);
void OpNotEvqp(P);
void OpPopEvq(P);
void OpPopZvq(P);
void OpPopa(P);
void OpPushEvq(P);
void OpPushZvq(P);
void OpPusha(P);
void OpRdrand(P);
void OpRdseed(P);
void OpRet(P);
void OpRetf(P);
void OpRetIw(P);
void OpSsePclmulqdq(P);
void OpAesimc(P);
void OpAesenc(P);
void OpAesenclast(P);
void OpAesdec(P);
void OpAesdeclast(P);
void OpAeskeygenassist(P);
void OpXaddEbGb(P);
void OpXaddEvqpGvqp(P);
void OpXchgGbEb(P);
void OpXchgGvqpEvqp(P);
void Op2f5(P);
void Op2f6(P);
void OpShx(P);
void OpRorx(P);

void FreeBig(void *, size_t);
void *AllocateBig(size_t, int, int, int, off_t);

u64 MaskAddress(u32, u64);
i64 GetIp(struct Machine *);
i64 GetPc(struct Machine *);
u64 AddressOb(P);
u64 AddressDi(P);
i64 AddressSi(P);
u64 GetSegmentBase(P, unsigned);
void SetCs(P, u16);
void LongBranch(P, u16, u64);
i64 DataSegment(P, u64);
i64 AddSegment(P, u64, u64);

void OpLddquVdqMdq(P);
void OpMaskMovDiXmmRegXmmRm(P);
void OpMov0f10(P);
void OpMov0f12(P);
void OpMov0f13(P);
void OpMov0f16(P);
void OpMov0f17(P);
void OpMov0f28(P);
void OpMov0f29(P);
void OpMov0f2b(P);
void OpMov0f6e(P);
void OpMov0f6f(P);
void OpMov0f7e(P);
void OpMov0f7f(P);
void OpMov0fD6(P);
void OpMov0fE7(P);
void OpMovWpsVps(P);
void OpMovntdqaVdqMdq(P);
void OpMovntiMdqpGdqp(P);
void OpPmovmskbGdqpNqUdq(P);

void OpUnpcklpsd(P);
void OpUnpckhpsd(P);
void OpPextrwGdqpUdqIb(P);
void OpPinsrwVdqEwIb(P);
void OpShuffle(P);
void OpShufpsd(P);
void OpSqrtpsd(P);
void OpRsqrtps(P);
void OpRcpps(P);
void OpComissVsWs(P);
void OpAddpsd(P);
void OpMulpsd(P);
void OpSubpsd(P);
void OpDivpsd(P);
void OpMinpsd(P);
void OpMaxpsd(P);
void OpCmppsd(P);
void OpAndpsd(P);
void OpAndnpsd(P);
void OpOrpsd(P);
void OpXorpsd(P);
void OpHaddpsd(P);
void OpHsubpsd(P);
void OpAddsubpsd(P);
void OpMovmskpsd(P);

void OpIncZv(P);
void OpDecZv(P);
void OpLes(P);
void OpLds(P);
void OpLss(P);
void OpLfs(P);
void OpLgs(P);
void OpJmpf(P);
void OpJmpfEq(P);
void OpClts(P);
void OpRdmsr(P);
void OpWrmsr(P);
void OpMovRqCq(P);
void OpMovCqRq(P);
void OpInAlImm(P);
void OpInAxImm(P);
void OpInAlDx(P);
void OpInAxDx(P);
void OpOutImmAl(P);
void OpOutImmAx(P);
void OpOutDxAl(P);
void OpOutDxAx(P);
void OpMovSwEvqp(P);
void OpMovEvqpSw(P);
void OpPushSeg(P);
void OpPopSeg(P);

extern void (*AddPath_StartOp_Hook)(P);

bool AddPath(P);
void FlushSkew(P);
bool CreatePath(P);
void CompletePath(P);
void AddPath_EndOp(P);
bool FuseBranchTest(P);
void AddPath_StartOp(P);
void Connect(P, u64, bool);
long GetPrologueSize(void);
bool FuseBranchCmp(P, bool);
i64 GetIp(struct Machine *);
void FinishPath(struct Machine *);
void FuseOp(struct Machine *, i64);
void AbandonPath(struct Machine *);
void AddIp(struct Machine *, long);
void BeginCod(struct Machine *, i64);
void AdvanceIp(struct Machine *, long);
void SkewIp(struct Machine *, long, long);

void Op2f01(P);
void OpTest(P);
void OpAlui(P);
void LoadAluArgs(P);
void LoadAluFlipArgs(P);
void ZeroRegFlags(struct Machine *, long);

i32 Imul32(i32, i32, struct Machine *);
i64 Imul64(i64, i64, struct Machine *);
void Mulx64(u64, struct Machine *, long, long);
u32 JustMul32(u32, u32, struct Machine *);
u64 JustMul64(u64, u64, struct Machine *);
void MulAxDx(u64, struct Machine *);
void JustMulAxDx(u64, struct Machine *);

void OpPsdMuls1(u8 *, struct Machine *, long);
void OpPsdAdds1(u8 *, struct Machine *, long);
void OpPsdSubs1(u8 *, struct Machine *, long);
void OpPsdDivs1(u8 *, struct Machine *, long);
void OpPsdMins1(u8 *, struct Machine *, long);
void OpPsdMaxs1(u8 *, struct Machine *, long);

void OpPsdMuld1(u8 *, struct Machine *, long);
void OpPsdAddd1(u8 *, struct Machine *, long);
void OpPsdSubd1(u8 *, struct Machine *, long);
void OpPsdDivd1(u8 *, struct Machine *, long);
void OpPsdMind1(u8 *, struct Machine *, long);
void OpPsdMaxd1(u8 *, struct Machine *, long);

void Int64ToFloat(i64, struct Machine *, long);
void Int32ToFloat(i32, struct Machine *, long);
void Int64ToDouble(i64, struct Machine *, long);
void Int32ToDouble(i32, struct Machine *, long);
void MovsdWpsVpsOp(u8 *, struct Machine *, long);

void LogCpu(struct Machine *);
const char *GetBacktrace(struct Machine *);
const char *DescribeOp(struct Machine *, i64);
int GetInstruction(struct Machine *, i64, struct XedDecodedInst *);

struct FileMap *GetFileMap(struct System *, i64);
const char *GetDirFildesPath(struct System *, int);
struct FileMap *AddFileMap(struct System *, i64, i64, const char *, u64);

void FlushCod(struct JitBlock *);
#if LOG_COD
void SetupCod(struct Machine *);
bool IsCodFd(int);
void WriteCod(const char *, ...) printf_attr(1);
void LogCodOp(struct Machine *, const char *);
#else
#define SetupCod(m)    (void)0
#define IsCodFd(fd)    false
#define LogCodOp(m, s) (void)0
#define WriteCod(...)  (void)0
#endif

MICRO_OP_SAFE u8 Cpl(struct Machine *m) {
  return !m->metal                              ? 3u
         : m->mode.genmode != XED_GEN_MODE_REAL ? (m->cs.sel & 3u)
                                                : 0u;
}

#define BEGIN_NO_PAGE_FAULTS \
  {                          \
    bool nofault_;           \
    nofault_ = m->nofault;   \
    m->nofault = true

#define END_NO_PAGE_FAULTS \
  m->nofault = nofault_;   \
  }

#endif /* BLINK_MACHINE_H_ */
