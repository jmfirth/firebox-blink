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
#include "blink/endian.h"
#include "blink/machine.h"
#include "blink/modrm.h"
#include "blink/rde.h"

struct clmul {
  u64 x, y;
};

static inline u64 Clmul32(u32 a, u32 b) {
  // Space the bits four apart before multiplying. Each coefficient in
  // a product has at most eight terms, so carries stay inside its nibble.
  const u64 m0 = 0x1111111111111111ull;
  const u64 m1 = m0 << 1;
  const u64 m2 = m0 << 2;
  const u64 m3 = m0 << 3;
  u64 a0 = a & m0, a1 = a & m1, a2 = a & m2, a3 = a & m3;
  u64 b0 = b & m0, b1 = b & m1, b2 = b & m2, b3 = b & m3;
  u64 c0 = a0 * b0 ^ a1 * b3 ^ a2 * b2 ^ a3 * b1;
  u64 c1 = a0 * b1 ^ a1 * b0 ^ a2 * b3 ^ a3 * b2;
  u64 c2 = a0 * b2 ^ a1 * b1 ^ a2 * b0 ^ a3 * b3;
  u64 c3 = a0 * b3 ^ a1 * b2 ^ a2 * b1 ^ a3 * b0;
  return (c0 & m0) | (c1 & m1) | (c2 & m2) | (c3 & m3);
}

static struct clmul Clmul64(u64 a, u64 b) {
  u64 lo = Clmul32(a, b);
  u64 hi = Clmul32(a >> 32, b >> 32);
  u64 mid = Clmul32(a ^ (a >> 32), b ^ (b >> 32)) ^ lo ^ hi;
  return (struct clmul){lo ^ (mid << 32), hi ^ (mid >> 32)};
}

void OpSsePclmulqdq(P) {
  u8 *dst = XmmRexrReg(m, rde);
  const u8 *src = GetXmmAddress(A);
  struct clmul res =
      Clmul64(Read64(dst + ((uimm0 & 0x01) << 3)),
              Read64(src + ((uimm0 & 0x10) >> 1)));
  Put64(dst + 0, res.x);
  Put64(dst + 8, res.y);
}
