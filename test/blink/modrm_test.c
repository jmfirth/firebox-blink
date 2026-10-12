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
#include <sys/mman.h>

#include "blink/assert.h"
#include "blink/endian.h"
#include "blink/machine.h"
#include "blink/map.h"
#include "blink/modrm.h"
#include "blink/x86.h"
#include "test/test.h"

struct System *s;
struct Machine *m;
struct XedDecodedInst xedd;

void SetUp(void) {
  InitMap();
  unassert((s = NewSystem(XED_MACHINE_MODE_LONG)));
  unassert((m = NewMachine(s, 0)));
  m->xedd = &xedd;
  memset(&xedd, 0, sizeof(xedd));
}

void TearDown(void) {
  FreeMachine(m);
}

TEST(modrm, testAddressSizeOverride_isNotPresent_keepsWholeExpression) {
  uint8_t op[] = {0x8d, 0x04, 0x03}; /* lea (%rbx,%rax,1),%eax */
  Write64(m->bx, 0x2);
  Write64(m->ax, 0xffffffff);
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op, sizeof(op), XED_MODE_LONG));
  EXPECT_EQ(0x100000001, ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                        m->xedd->op.uimm0));
}

TEST(modrm, testAddressSizeOverride_isPresent_modulesWholeExpression) {
  uint8_t op[] = {0x67, 0x8d, 0x04, 0x03}; /* lea (%ebx,%eax,1),%eax */
  Write64(m->bx, 0x2);
  Write64(m->ax, 0xffffffff);
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op, sizeof(op), XED_MODE_LONG));
  EXPECT_EQ(0x000000001, ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                        m->xedd->op.uimm0));
}

TEST(modrm, testOverflow_doesntTriggerTooling) {
  uint8_t op[] = {0x8d, 0x04, 0x03}; /* lea (%rbx,%rax,1),%eax */
  Write64(m->bx, 0x0000000000000001);
  Write64(m->ax, 0x7fffffffffffffff);
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op, sizeof(op), XED_MODE_LONG));
  EXPECT_EQ(0x8000000000000000ull,
            (uint64_t)ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                     m->xedd->op.uimm0));
}

TEST(modrm, testPuttingOnTheRiz) {
  static uint8_t op[][15] = {
      {0x8d, 0b00110100, 0b00100110},        // lea (%rsi),%esi
      {0x67, 0x8d, 0b00110100, 0b11100110},  // lea (%esi,%eiz,8),%esi
      {103, 141, 180, 229, 55, 19, 3, 0},    // lea 0x31337(%ebp,%eiz,8),%esi
      {141, 52, 229, 55, 19, 3, 0},          // lea 0x31337,%esi
  };
  Write64(m->si, 0x100000001);
  Write64(m->bp, 0x200000002);
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op[0], sizeof(op[0]), XED_MODE_LONG));
  EXPECT_EQ(0x100000001, ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                        m->xedd->op.uimm0));
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op[1], sizeof(op[1]), XED_MODE_LONG));
  EXPECT_EQ(0x000000001, ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                        m->xedd->op.uimm0));
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op[2], sizeof(op[2]), XED_MODE_LONG));
  EXPECT_EQ(0x31339, ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                    m->xedd->op.uimm0));
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op[3], sizeof(op[3]), XED_MODE_LONG));
  EXPECT_EQ(0x31337, ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                    m->xedd->op.uimm0));
}

TEST(modrm, testSibIndexOnly) {
  // lea 0x0(,%rcx,4),%r8
  //       mod                  = 0b00  (0)
  //       reg                  = 0b000 (0)
  //       rm                   = 0b100 (4)
  //       scale                = 0b10  (2)
  //       index                = 0b001 (1)
  //       base                 = 0b101 (5)
  uint8_t op[] = {0x4c, 0x8d, 0x04, 0x8d, 0, 0, 0, 0};
  Write64(m->bp, 0x123);
  Write64(m->cx, 0x123);
  ASSERT_EQ(0, DecodeInstruction(m->xedd, op, sizeof(op), XED_MODE_LONG));
  EXPECT_TRUE(Rexw(m->xedd->op.rde));
  EXPECT_TRUE(Rexr(m->xedd->op.rde));
  EXPECT_FALSE(Rexb(m->xedd->op.rde));
  EXPECT_EQ(0b000, ModrmReg(m->xedd->op.rde));
  EXPECT_EQ(0b100, ModrmRm(m->xedd->op.rde));
  EXPECT_EQ(0x123 * 4,
            (uint64_t)ComputeAddress(m, m->xedd->op.rde, m->xedd->op.disp,
                                     m->xedd->op.uimm0));
}

#ifdef FBX_TLB_STATS
TEST(tlb, diagnosticsPreserveFaultErrnoAndCountHits) {
  const u64 page = 0x400000;
  const u64 entry = PAGE_V | PAGE_U | PAGE_HOST | 0x100000;
  unsigned key = (page >> 12) & (sizeof(m->tlb) / sizeof(*m->tlb) - 1);
  m->tlb[key].page = page;
  m->tlb[key].entry = entry;
  errno = EBUSY;
  EXPECT_EQ(entry, FindPageTableEntry(m, page));
  EXPECT_EQ(EBUSY, errno);
  EXPECT_EQ(1, m->tlbstats.hits);
  EXPECT_EQ(0, m->tlbstats.misses);
  /* First miss is sampled; the ending clock must preserve EFAULT. */
  EXPECT_EQ(0, FindPageTableEntry(m, 0x800000000000ull));
  EXPECT_EQ(EFAULT, errno);
  EXPECT_EQ(1, m->tlbstats.misses);
  EXPECT_EQ(1, m->tlbstats.samples);
  EXPECT_EQ(0, m->tlbstats.evictions);
  EXPECT_EQ(entry, m->tlb[key].entry);
}
#endif

TEST(tlb, invalidationClearsEverySlotBeforeAnAccess) {
  unsigned i;
  const unsigned slots = sizeof(m->tlb) / sizeof(*m->tlb);
  for (i = 0; i < slots; ++i) {
    m->tlb[i].page = (u64)i << 12;
    m->tlb[i].entry = PAGE_V | PAGE_HOST | PAGE_U;
  }
  m->opcache->codevirt = 0x400000;
  m->opcache->codehost = (void *)1;
  atomic_store_explicit(&m->invalidated, true, memory_order_release);
  EXPECT_EQ(0, FindPageTableEntry(m, 0x800000000000ull));
  EXPECT_EQ(EFAULT, errno);
  EXPECT_FALSE(atomic_load_explicit(&m->invalidated, memory_order_acquire));
  for (i = 0; i < slots; ++i) {
    EXPECT_EQ(0, m->tlb[i].page);
    EXPECT_EQ(0, m->tlb[i].entry);
  }
  EXPECT_EQ(0, m->opcache->codevirt);
  EXPECT_EQ(0, (uintptr_t)m->opcache->codehost);
}

TEST(tlb, executableWritesInvalidateTcWithoutNativeJit) {
  const u64 page = 0x400000;
  unsigned key = (page >> 12) & (BLINK_TLB_SIZE - 1);
  m->tlb[key].page = page;
  m->tlb[key].entry = PAGE_V | PAGE_U | PAGE_RW | PAGE_HOST | PAGE_XD | 0x100000;
  EXPECT_EQ(0x100000, (uintptr_t)LookupAddress2(m, page, PAGE_U | PAGE_RW,
                                              PAGE_U | PAGE_RW));
  EXPECT_FALSE(atomic_load_explicit(&m->opcache->invalidated, memory_order_acquire));
  m->tlb[key].entry &= ~PAGE_XD;
  EXPECT_EQ(0x100000, (uintptr_t)LookupAddress2(m, page, PAGE_U | PAGE_RW,
                                              PAGE_U | PAGE_RW));
  EXPECT_TRUE(atomic_load_explicit(&m->opcache->invalidated, memory_order_acquire));
}

#ifndef DISABLE_THREADS
static _Atomic(struct Machine *) g_reset_machine;
static _Atomic(void *) g_reset_page;
static _Atomic(size_t) g_reset_pagesize;
static volatile sig_atomic_t g_reset_faults;

static void PublishInvalidationDuringReset(int sig, siginfo_t *info, void *ctx) {
  struct Machine *target = atomic_load_explicit(&g_reset_machine, memory_order_relaxed);
  void *page = atomic_load_explicit(&g_reset_page, memory_order_relaxed);
  size_t size = atomic_load_explicit(&g_reset_pagesize, memory_order_relaxed);
  if ((sig != SIGSEGV && sig != SIGBUS) ||
      (uintptr_t)info->si_addr < (uintptr_t)page ||
      (uintptr_t)info->si_addr >= (uintptr_t)page + size) _Exit(90);
  if (mprotect(page, size, PROT_READ | PROT_WRITE)) _Exit(91);
  atomic_store_explicit(&target->invalidated, true, memory_order_release);
  ++g_reset_faults;
}

TEST(tlb, publicationDuringResetIsNotLost) {
  void *allocation;
  size_t pagesize = sysconf(_SC_PAGESIZE);
  size_t offset = offsetof(struct Machine, tlb);
  struct sigaction action = {0}, old, old_bus;
  struct Machine *target;
  ASSERT_EQ(0, posix_memalign(&allocation, pagesize, 2 * pagesize + sizeof(*target)));
  memset(allocation, 0, 2 * pagesize + sizeof(*target));
  /* Put invalidated before the boundary and the TLB on the protected page.
     The first reset store faults, deterministically publishing DURING reset. */
  target = (void *)((u8 *)allocation + pagesize -
                    (offset / _Alignof(struct Machine)) * _Alignof(struct Machine));
  void *page = (u8 *)allocation + pagesize;
  atomic_store_explicit(&g_reset_machine, target, memory_order_relaxed);
  atomic_store_explicit(&g_reset_page, page, memory_order_relaxed);
  atomic_store_explicit(&g_reset_pagesize, pagesize, memory_order_relaxed);
  g_reset_faults = 0;
  action.sa_sigaction = PublishInvalidationDuringReset;
  action.sa_flags = SA_SIGINFO;
  sigemptyset(&action.sa_mask);
  ASSERT_EQ(0, sigaction(SIGSEGV, &action, &old));
  ASSERT_EQ(0, sigaction(SIGBUS, &action, &old_bus));
  atomic_store_explicit(&target->invalidated, true, memory_order_release);
  ASSERT_EQ(0, mprotect(page, pagesize, PROT_READ));
  u64 result = FindPageTableEntry(target, 0x800000000000ull);
  ASSERT_EQ(0, sigaction(SIGSEGV, &old, 0));
  ASSERT_EQ(0, sigaction(SIGBUS, &old_bus, 0));
  EXPECT_EQ(0, result);
  EXPECT_EQ(1, g_reset_faults);
  EXPECT_TRUE(atomic_load_explicit(&target->invalidated, memory_order_acquire));
  free(allocation);
}
#endif
