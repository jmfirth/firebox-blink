#ifndef BLINK_MOP_H_
#define BLINK_MOP_H_
#include <limits.h>
#include <stdbool.h>

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/builtin.h"
#include "blink/dll.h"
#include "blink/endian.h"
#include "blink/spin.h"
#include "blink/thread.h"
#include "blink/tsan.h"
#include "blink/tunables.h"
#include "blink/types.h"

#define FUTEX_CONTAINER(e) DLL_CONTAINER(struct Futex, elem, e)

#define FUTEX_WAITER_CONTAINER(e) DLL_CONTAINER(struct FutexWaiter, elem, e)
#define kFutexWaiterMax           1024

// One address with sleepers. `waiters` counts the threads that may still
// touch it (its queue, plus a requeued sleeper that has not yet moved off its
// condition variable); it is freed when that reaches zero.
struct Futex {
  i64 key;
  int waiters;
  struct Dll elem;
  struct Dll *queue;  // FutexWaiter records, oldest first
  pthread_cond_t_ cond;
  pthread_mutex_t_ lock;
};

// firebox#D1K: one sleeping thread, so a wake can choose whom it wakes (by
// bitset, by count) and a requeue can move a sleeper to another address.
// `futex` and `queue` membership change under the futexes lock and the locks
// of both futexes involved; `woken` under its futex's lock.
struct FutexWaiter {
  struct Dll elem;
  struct Futex *futex;  // where it sleeps now
  struct Futex *left;   // where it slept before a requeue, still referenced
  u32 bitset;
  bool woken;
  bool requeued;
};

struct Futexes {
  struct Dll *active;
  struct Dll *free;
  struct Dll *freewaiters;
  pthread_mutex_t_ lock;
  struct Futex mem[kFutexMax];
  struct FutexWaiter waiters[kFutexWaiterMax];
};

struct Bus {
  /* When software uses locks or semaphores to synchronize processes,
     threads, or other code sections; Intel recommends that only one lock
     or semaphore be present within a cache line (or 128 byte sector, if
     128-byte sector is supported). In processors based on Intel NetBurst
     microarchitecture (which support 128-byte sector consisting of two
     cache lines), following this recommendation means that each lock or
     semaphore should be contained in a 128-byte block of memory that
     begins on a 128-byte boundary. The practice minimizes the bus traffic
     required to service locks. ──Intel V.3 §8.10.6.7 */
  _Alignas(kSemSize) _Atomic(u32) lock[kBusCount][kSemSize / sizeof(int)];
  struct Futexes futexes;
  // What the arm64 core counts cache flushes of shared pages in. They reach
  // every process forked from this Blink (firebox#AGP).
  _Alignas(kSemSize) u32 arm_flushes[256];
};

extern struct Bus *g_bus;
extern struct Futexes g_futexes;  // of this process alone

void InitBus(void);
void InitFutexes(struct Futexes *, bool);
void LockBus(const u8 *);
void UnlockBus(const u8 *);

/* firebox#H7S: whether the host has a native 64-bit atomic. wasm32 does
   (i64.atomic.*) although its pointers are 32 bits, so CAN_64BIT is the
   wrong question for a locked 64-bit op: answering it with the bus stripe
   made every 64-bit LOCK RMW and XCHG a plain load and store that only this
   process's stripe guarded, and two processes on one MAP_SHARED word lost
   updates and admitted two owners to a lock. A host atomic on the host
   pointer is atomic for every process that maps the page. */
#if CAN_64BIT || defined(__wasm_atomics__)
#define BUS_ATOMIC64 1
#else
#define BUS_ATOMIC64 0
#endif

/* firebox#GHC: x86 makes every LOCK-prefixed RMW and memory XCHG atomic
   against every other one. One discipline does that here: every guest
   locked op holds the bus stripe for its address. Aligned ops of up to 8
   bytes do their read-modify-write as one native wasm atomic inside the
   stripe (so plain aligned loads and stores elsewhere stay untorn); a
   misaligned op and CMPXCHG16B (wasm has no 128-bit atomic) use plain or
   per-half accesses, which the stripe alone makes atomic. A native atomic
   outside the stripe would not be atomic against those, which was the bug.
   Measured (blink64, M1): +1% for uncontended lock xadd, +13% for a futex
   mutex under 4-way contention, +80% for 4 threads hammering one word, no
   change in `claude --help`. */
#define BUS_ATOMIC(p, expr)               \
  __extension__({                         \
    LockBus((const u8 *)(p));             \
    __typeof__(expr) r_ = (expr);         \
    UnlockBus((const u8 *)(p));           \
    r_;                                   \
  })

i64 Load8(const u8[1]) nosideeffect;
i64 Load16(const u8[2]) nosideeffect;
i64 Load32(const u8[4]) nosideeffect;
i64 Load64(const u8[8]) nosideeffect;
i64 Load64Unlocked(const u8[8]) nosideeffect;

void Store8(u8[1], u64);
void Store16(u8[2], u64);
void Store32(u8[4], u64);
void Store64(u8[8], u64);
void Store64Unlocked(u8[8], u64);

i64 ReadRegisterSigned(u64, u8[8]);
u64 ReadMemory(u64, u8[8]);
u64 ReadMemorySigned(u64, u8[8]);
u64 ReadMemoryUnlocked(u64, u8[8]);
u64 ReadRegister(u64, u8[8]);
void WriteMemory(u64, u8[8], u64);
void WriteMemoryUnlocked(u64, u8[8], u64);
void WriteRegister(u64, u8[8], u64);
void WriteRegisterOrMemory(u64, u8[8], u64);

i64 ReadMemoryBW(u64, u8[8]);
i64 ReadRegisterBW(u64, u8[8]);
void WriteMemoryBW(u64, u8[8], u64);
void WriteRegisterBW(u64, u8[8], u64);
i64 ReadRegisterOrMemoryBW(u64, u8[8]);
void WriteRegisterOrMemoryBW(u64, u8[8], u64);
extern pthread_mutex_t_ g_ptelock;
u64 LoadPte32_(const u8 *) nosideeffect;
bool CasPte32_(u8 *, u64, u64);
void StorePte32_(u8 *, u64);

// wasm32 has atomic i64 even with 32-bit pointers. Page tables are
// page-aligned and every slot is at an eight-byte offset. An acquire
// load can observe a concurrent update, so it must not be marked pure.
static inline u64 LoadPte(const u8 *pte) {
#if BUS_ATOMIC64
  return Little64(
      atomic_load_explicit((_Atomic(u64) *)pte, memory_order_acquire));
#else
  return LoadPte32_(pte);
#endif
}

static inline void StorePte(u8 *pte, u64 val) {
#if BUS_ATOMIC64
  atomic_store_explicit((_Atomic(u64) *)pte, Little64(val),
                        memory_order_release);
#else
  StorePte32_(pte, val);
#endif
}

static inline bool CasPte(u8 *pte, u64 oldval, u64 newval) {
#if BUS_ATOMIC64
  oldval = Little64(oldval);
  return atomic_compare_exchange_strong_explicit(
      (_Atomic(u64) *)pte, &oldval, Little64(newval),  //
      memory_order_release, memory_order_relaxed);
#else
  return CasPte32_(pte, oldval, newval);
#endif
}

#endif /* BLINK_MOP_H_ */
