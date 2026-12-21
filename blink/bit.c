/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "blink/bus.h"
#include "blink/flags.h"
#include "blink/machine.h"
#include "blink/modrm.h"
#include "blink/rde.h"

static u64 Bts(u64 x, u64 y) {
  return x | y;
}

static u64 Btr(u64 x, u64 y) {
  return x & ~y;
}

static u64 Btc(u64 x, u64 y) {
  return (x & ~y) | (~x & y);
}

static u64 BitOp(int op, u64 x, u64 y) {
  switch (op) {
    case 5:
      return Bts(x, y);
    case 6:
      return Btr(x, y);
    default:
      return Btc(x, y);
  }
}

/* Atomically applies BTS (5), BTR (6) or BTC (7) with mask `y` to the
   naturally aligned 2 << (w - 1) byte word at `p`; returns the old value. */
static u64 LockedBitOp(u8 *p, int w, int op, u64 y) {
  switch (w) {
    case 1: {
      u16 x, z;
      x = atomic_load_explicit((_Atomic(u16) *)p, memory_order_acquire);
      do {
        z = Little16(BitOp(op, Little16(x), y));
      } while (!BUS_ATOMIC(p, atomic_compare_exchange_weak_explicit(
                                  (_Atomic(u16) *)p, &x, z,
                                  memory_order_acq_rel, memory_order_acquire)));
      return Little16(x);
    }
    case 2: {
      u32 x, z;
      x = atomic_load_explicit((_Atomic(u32) *)p, memory_order_acquire);
      do {
        z = Little32(BitOp(op, Little32(x), y));
      } while (!BUS_ATOMIC(p, atomic_compare_exchange_weak_explicit(
                                  (_Atomic(u32) *)p, &x, z,
                                  memory_order_acq_rel, memory_order_acquire)));
      return Little32(x);
    }
    default: {
      u64 x, z;
      x = atomic_load_explicit((_Atomic(u64) *)p, memory_order_acquire);
      do {
        z = Little64(BitOp(op, Little64(x), y));
      } while (!BUS_ATOMIC(p, atomic_compare_exchange_weak_explicit(
                                  (_Atomic(u64) *)p, &x, z,
                                  memory_order_acq_rel, memory_order_acquire)));
      return Little64(x);
    }
  }
}

void OpBit(P) {
  u8 *p;
  int op;
  i64 bitdisp;
  unsigned bit;
  u64 v, x, y, z;
  u8 w, W[2][2] = {{2, 3}, {1, 3}};
  w = W[Osz(rde)][Rexw(rde)];
  if (Opcode(rde) == 0xBA) {
    op = ModrmReg(rde);
    if (op < 4) OpUdImpl(m);  // 0F BA /0../3, before touching the operand
    bit = uimm0 & ((8 << w) - 1);
    bitdisp = 0;
  } else {
    op = (Opcode(rde) & 070) >> 3;
    bitdisp = ReadRegisterSigned(rde, RegRexrReg(m, rde));
    bit = bitdisp & ((8 << w) - 1);
    bitdisp &= -(8 << w);
    bitdisp >>= 3;
  }
  if (IsModrmRegister(rde)) {
    p = RegRexbRm(m, rde);
  } else {
    v = MaskAddress(Eamode(rde), ComputeAddress(A) + bitdisp);
    p = ReserveAddress(m, v, 1 << w, op != 4);
  }
  y = 1;
  y <<= bit;
  /* firebox#GHC: an aligned LOCK BTS/BTR/BTC is a native CAS loop, like
     every other aligned locked RMW and XCHG in this emulator. A bus-locked
     load and store here is not atomic against them: Zig's mutex takes the
     lock with `lock bts` and releases it with `xchg`, and mixing the two
     schemes on one word admits two owners or none. */
  if (Lock(rde) && !IsModrmRegister(rde) && op >= 5 &&
      !((uintptr_t)p & ((1u << w) - 1))) {
    m->flags = SetFlag(m->flags, FLAGS_CF, !!(y & LockedBitOp(p, w, op, y)));
    return;
  }
  /* firebox#H7S, firebox#7VC: the decoder admits LOCK here only for BTS,
     BTR and BTC on memory (IsLockable), so a locked op is a misaligned one
     and holds the stripe from its read to its write. Inside it the plain
     accessors must not take the stripe again: on wasm32 Store64 does, and
     a misaligned lock btsq waited on itself forever. */
  if (Lock(rde)) {
    LockBus(p);
    x = ReadMemoryUnlocked(rde, p);
  } else {
    x = ReadMemory(rde, p);
  }
  m->flags = SetFlag(m->flags, FLAGS_CF, !!(y & x));
  if (op == 4) {
    if (Lock(rde)) UnlockBus(p);
    return;
  }
  z = BitOp(op, x, y);
  if (Lock(rde)) {
    WriteMemoryUnlocked(rde, p, z);
    UnlockBus(p);
  } else {
    WriteRegisterOrMemory(rde, p, z);
  }
}
