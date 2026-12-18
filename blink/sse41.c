/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2026 Justine Alexandra Roberts Tunney                              │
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
#include <math.h>
#include <stdbool.h>
#include <string.h>

#include "blink/endian.h"
#include "blink/flags.h"
#include "blink/machine.h"
#include "blink/modrm.h"
#include "blink/pun.h"
#include "blink/sse.h"

/**
 * @fileoverview SSE4.1 instructions, plus pcmpgtq from SSE4.2.
 *
 * firebox#HS7: ported from upstream blink 525d1d9 (blink/sse41.c), minus
 * its VEX paths (this fork decodes no VEX), with NaN results made explicit
 * for ROUND* and DPPS/DPPD, so they do not depend on the host's NaN rules
 * (wasm returns a canonical NaN where x86 returns the input quieted).
 * Checked instruction by instruction against an Intel CPU (Rosetta 2 is
 * wrong on PTEST flags and DPPS/DPPD NaN order, so it is not the oracle):
 * packages/blink64/smoke/sse4.c in the firebox tree.
 *
 * These exist only with the 66 prefix. A legacy-SSE m128 operand must be
 * 16-byte aligned (GetXmmAddress faults otherwise, as #GP does); the
 * narrower operands of PMOVSX/PMOVZX, ROUNDSS/SD, PINSR*, INSERTPS and
 * the PEXTR* stores have no alignment requirement.
 */

static void RequireOsz(P) {
  if (!Osz(rde)) {
    OpUdImpl(m);
  }
}

static u8 *GetXmmSrc(P, size_t n) {
  if (IsModrmRegister(rde)) {
    return XmmRexbRm(m, rde);
  } else {
    return ComputeReserveAddressRead(A, n);
  }
}

static inline void OpSse41(P, void kernel(u8[16], const u8[16])) {
  u8 y[16];
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  kernel(XmmRexrReg(m, rde), y);
}

// x86 NaN rules for a binary SSE operation r = x op y: a NaN operand is
// returned quieted, the first one in operand order winning; an invalid
// operation on non-NaN inputs gives the negative default NaN.
static float FixNan2f(float r, float x, float y) {
  union FloatPun ur, ux, uy;
  ur.f = r;
  ux.f = x;
  uy.f = y;
  if (!isnan(r)) return r;
  if (isnan(x)) {
    ux.i |= 0x00400000;
    return ux.f;
  }
  if (isnan(y)) {
    uy.i |= 0x00400000;
    return uy.f;
  }
  ur.i = 0xffc00000;
  return ur.f;
}

static double FixNan2d(double r, double x, double y) {
  union DoublePun ur, ux, uy;
  ur.f = r;
  ux.f = x;
  uy.f = y;
  if (!isnan(r)) return r;
  if (isnan(x)) {
    ux.i |= 0x0008000000000000;
    return ux.f;
  }
  if (isnan(y)) {
    uy.i |= 0x0008000000000000;
    return uy.f;
  }
  ur.i = 0xfff8000000000000;
  return ur.f;
}

////////////////////////////////////////////////////////////////////////////////
// BINARY KERNELS

static void SsePcmpeqq(u8 x[16], const u8 y[16]) {
  int i;
  for (i = 0; i < 16; i += 8) {
    Put64(x + i, Get64(x + i) == Get64(y + i) ? -1 : 0);
  }
}

static void SsePcmpgtq(u8 x[16], const u8 y[16]) {
  int i;
  for (i = 0; i < 16; i += 8) {
    Put64(x + i, (i64)Get64(x + i) > (i64)Get64(y + i) ? -1 : 0);
  }
}

static void SsePmuldq(u8 x[16], const u8 y[16]) {
  int i;
  for (i = 0; i < 16; i += 8) {
    Put64(x + i, (u64)((i64)(i32)Get32(x + i) * (i64)(i32)Get32(y + i)));
  }
}

static u16 SaturateUnsignedWord(i32 x) {
  return x < 0 ? 0 : x > 65535 ? 65535 : x;
}

static void SsePackusdw(u8 x[16], const u8 y[16]) {
  int i;
  u16 r[8];
  for (i = 0; i < 4; ++i) {
    r[i + 0] = SaturateUnsignedWord((i32)Get32(x + i * 4));
    r[i + 4] = SaturateUnsignedWord((i32)Get32(y + i * 4));
  }
  for (i = 0; i < 8; ++i) {
    Put16(x + i * 2, r[i]);
  }
}

#define Get8(p)    (*(p))
#define Put8(p, v) (*(p) = (v))

#define MINMAX(NAME, T, N, GET, PUT, CMP)      \
  static void NAME(u8 x[16], const u8 y[16]) { \
    int i;                                     \
    T a, b;                                    \
    for (i = 0; i < 16; i += N) {              \
      a = (T)GET(x + i);                       \
      b = (T)GET(y + i);                       \
      PUT(x + i, CMP ? a : b);                 \
    }                                          \
  }

MINMAX(SsePminsb, i8, 1, Get8, Put8, a < b)
MINMAX(SsePminsd, i32, 4, Get32, Put32, a < b)
MINMAX(SsePminuw, u16, 2, Get16, Put16, a < b)
MINMAX(SsePminud, u32, 4, Get32, Put32, a < b)
MINMAX(SsePmaxsb, i8, 1, Get8, Put8, a > b)
MINMAX(SsePmaxsd, i32, 4, Get32, Put32, a > b)
MINMAX(SsePmaxuw, u16, 2, Get16, Put16, a > b)
MINMAX(SsePmaxud, u32, 4, Get32, Put32, a > b)

static void SsePhminposuw(u8 x[16], const u8 y[16]) {
  int i, k;
  u16 w, min;
  for (min = Get16(y), k = 0, i = 1; i < 8; ++i) {
    if ((w = Get16(y + i * 2)) < min) {
      min = w;
      k = i;
    }
  }
  memset(x, 0, 16);
  Put16(x + 0, min);
  Put16(x + 2, k);
}

void OpSsePcmpeqq(P) {
  OpSse41(A, SsePcmpeqq);
}
void OpSsePcmpgtq(P) {
  OpSse41(A, SsePcmpgtq);
}
void OpSsePmuldq(P) {
  OpSse41(A, SsePmuldq);
}
void OpSsePackusdw(P) {
  OpSse41(A, SsePackusdw);
}
void OpSsePminsb(P) {
  OpSse41(A, SsePminsb);
}
void OpSsePminsd(P) {
  OpSse41(A, SsePminsd);
}
void OpSsePminuw(P) {
  OpSse41(A, SsePminuw);
}
void OpSsePminud(P) {
  OpSse41(A, SsePminud);
}
void OpSsePmaxsb(P) {
  OpSse41(A, SsePmaxsb);
}
void OpSsePmaxsd(P) {
  OpSse41(A, SsePmaxsd);
}
void OpSsePmaxuw(P) {
  OpSse41(A, SsePmaxuw);
}
void OpSsePmaxud(P) {
  OpSse41(A, SsePmaxud);
}
void OpSsePhminposuw(P) {
  OpSse41(A, SsePhminposuw);
}

////////////////////////////////////////////////////////////////////////////////
// VARIABLE BLENDING (implicit xmm0 mask) AND PTEST

static void OpBlendv(P, int size) {
  int i;
  u8 y[16], k[16], *x;
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  memcpy(k, m->xmm[0], 16);
  x = XmmRexrReg(m, rde);
  for (i = 0; i < 16; i += size) {
    if (k[i + size - 1] & 0x80) {
      memcpy(x + i, y + i, size);
    }
  }
}

void OpSsePblendvb(P) {
  OpBlendv(A, 1);
}

void OpSseBlendvps(P) {
  OpBlendv(A, 4);
}

void OpSseBlendvpd(P) {
  OpBlendv(A, 8);
}

void OpSsePtest(P) {
  int i;
  bool zf, cf;
  u8 y[16], *x;
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  x = XmmRexrReg(m, rde);
  for (zf = cf = true, i = 0; i < 16; ++i) {
    if (x[i] & y[i]) zf = false;
    if (~x[i] & y[i]) cf = false;
  }
  m->flags = SetFlag(m->flags, FLAGS_ZF, zf);
  m->flags = SetFlag(m->flags, FLAGS_CF, cf);
  m->flags = SetFlag(m->flags, FLAGS_PF, false);
  m->flags = SetFlag(m->flags, FLAGS_AF, false);
  m->flags = SetFlag(m->flags, FLAGS_SF, false);
  m->flags = SetFlag(m->flags, FLAGS_OF, false);
}

////////////////////////////////////////////////////////////////////////////////
// SIGN / ZERO EXTENSION

static void OpPmovx(P, int from, int to, bool sign) {
  int i, n;
  i64 v;
  u8 y[16], r[16];
  RequireOsz(A);
  n = 16 / to;  // number of elements
  memcpy(y, GetXmmSrc(A, n * from), n * from);
  for (i = 0; i < n; ++i) {
    switch (from) {
      case 1:
        v = sign ? (i64)(i8)y[i] : (i64)y[i];
        break;
      case 2:
        v = sign ? (i64)(i16)Get16(y + i * 2) : (i64)Get16(y + i * 2);
        break;
      default:
        v = sign ? (i64)(i32)Get32(y + i * 4) : (i64)Get32(y + i * 4);
        break;
    }
    switch (to) {
      case 2:
        Put16(r + i * 2, v);
        break;
      case 4:
        Put32(r + i * 4, v);
        break;
      default:
        Put64(r + i * 8, v);
        break;
    }
  }
  memcpy(XmmRexrReg(m, rde), r, 16);
}

void OpSsePmovsxbw(P) {
  OpPmovx(A, 1, 2, true);
}
void OpSsePmovsxbd(P) {
  OpPmovx(A, 1, 4, true);
}
void OpSsePmovsxbq(P) {
  OpPmovx(A, 1, 8, true);
}
void OpSsePmovsxwd(P) {
  OpPmovx(A, 2, 4, true);
}
void OpSsePmovsxwq(P) {
  OpPmovx(A, 2, 8, true);
}
void OpSsePmovsxdq(P) {
  OpPmovx(A, 4, 8, true);
}
void OpSsePmovzxbw(P) {
  OpPmovx(A, 1, 2, false);
}
void OpSsePmovzxbd(P) {
  OpPmovx(A, 1, 4, false);
}
void OpSsePmovzxbq(P) {
  OpPmovx(A, 1, 8, false);
}
void OpSsePmovzxwd(P) {
  OpPmovx(A, 2, 4, false);
}
void OpSsePmovzxwq(P) {
  OpPmovx(A, 2, 8, false);
}
void OpSsePmovzxdq(P) {
  OpPmovx(A, 4, 8, false);
}

////////////////////////////////////////////////////////////////////////////////
// ROUNDING
//
// imm8 bit 2 selects MXCSR.RC, else bits 1:0 are the mode. The rounding is
// computed explicitly, never through the host's rounding mode, so it is
// exact on wasm (which only rounds to nearest). A NaN input is returned
// quieted, as x86 does. MXCSR exception flags are not modelled (blink does
// not track them for any SSE operation on this host).

static int GetRoundingMode(P) {
  if (uimm0 & 4) {
    return (m->mxcsr >> 13) & 3;
  } else {
    return uimm0 & 3;
  }
}

static double RoundDouble(double x, int mode) {
  switch (mode) {
    case 0:
      return nearbyint(x);  // ties to even under the default fenv
    case 1:
      return floor(x);
    case 2:
      return ceil(x);
    default:
      return trunc(x);
  }
}

static float RoundFloat(float x, int mode) {
  switch (mode) {
    case 0:
      return nearbyintf(x);
    case 1:
      return floorf(x);
    case 2:
      return ceilf(x);
    default:
      return truncf(x);
  }
}

static void OpRound(P, bool dbl, bool scalar) {
  int i, n, mode;
  u8 y[16], *x;
  RequireOsz(A);
  mode = GetRoundingMode(A);
  n = scalar ? (dbl ? 8 : 4) : 16;
  if (scalar) {
    memcpy(y, GetXmmSrc(A, n), n);
  } else {
    memcpy(y, GetXmmAddress(A), 16);
  }
  x = XmmRexrReg(m, rde);
  if (dbl) {
    for (i = 0; i < n; i += 8) {
      union DoublePun u;
      u.i = Get64(y + i);
      if (isnan(u.f)) {
        u.i |= 0x0008000000000000;
      } else {
        u.f = RoundDouble(u.f, mode);
      }
      Put64(x + i, u.i);
    }
  } else {
    for (i = 0; i < n; i += 4) {
      union FloatPun u;
      u.i = Get32(y + i);
      if (isnan(u.f)) {
        u.i |= 0x00400000;
      } else {
        u.f = RoundFloat(u.f, mode);
      }
      Put32(x + i, u.i);
    }
  }
}

void OpSseRoundps(P) {
  OpRound(A, false, false);
}
void OpSseRoundpd(P) {
  OpRound(A, true, false);
}
void OpSseRoundss(P) {
  OpRound(A, false, true);
}
void OpSseRoundsd(P) {
  OpRound(A, true, true);
}

////////////////////////////////////////////////////////////////////////////////
// IMMEDIATE BLENDING

static void OpBlend(P, int size, int count) {
  int i;
  u8 y[16], *x;
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  x = XmmRexrReg(m, rde);
  for (i = 0; i < count; ++i) {
    if (uimm0 & (1 << i)) {
      memcpy(x + i * size, y + i * size, size);
    }
  }
}

void OpSseBlendps(P) {
  OpBlend(A, 4, 4);
}
void OpSseBlendpd(P) {
  OpBlend(A, 8, 2);
}
void OpSsePblendw(P) {
  OpBlend(A, 2, 8);
}

////////////////////////////////////////////////////////////////////////////////
// INSERTION / EXTRACTION

static void OpPextr(P, int size, int index) {
  u8 *x, *p;
  u64 v;
  RequireOsz(A);
  x = XmmRexrReg(m, rde) + index * size;
  switch (size) {
    case 1:
      v = *x;
      break;
    case 2:
      v = Get16(x);
      break;
    case 4:
      v = Get32(x);
      break;
    default:
      v = Get64(x);
      break;
  }
  if (IsModrmRegister(rde)) {
    Put64(RegRexbRm(m, rde), v);  // zero extends
  } else {
    p = ComputeReserveAddressWrite(A, size);
    switch (size) {
      case 1:
        *p = v;
        break;
      case 2:
        Put16(p, v);
        break;
      case 4:
        Put32(p, v);
        break;
      default:
        Put64(p, v);
        break;
    }
  }
}

void OpSsePextrb(P) {
  OpPextr(A, 1, uimm0 & 15);
}

void OpSsePextrw3a(P) {
  OpPextr(A, 2, uimm0 & 7);
}

void OpSsePextrdq(P) {
  if (Rexw(rde)) {
    OpPextr(A, 8, uimm0 & 1);
  } else {
    OpPextr(A, 4, uimm0 & 3);
  }
}

void OpSseExtractps(P) {
  OpPextr(A, 4, uimm0 & 3);
}

static void OpPinsr(P, int size, int index) {
  u64 v;
  u8 *p;
  RequireOsz(A);
  if (IsModrmRegister(rde)) {
    v = Get64(RegRexbRm(m, rde));
  } else {
    p = ComputeReserveAddressRead(A, size);
    switch (size) {
      case 1:
        v = *p;
        break;
      case 4:
        v = Get32(p);
        break;
      default:
        v = Get64(p);
        break;
    }
  }
  p = XmmRexrReg(m, rde) + index * size;
  switch (size) {
    case 1:
      *p = v;
      break;
    case 4:
      Put32(p, v);
      break;
    default:
      Put64(p, v);
      break;
  }
}

void OpSsePinsrb(P) {
  OpPinsr(A, 1, uimm0 & 15);
}

void OpSsePinsrdq(P) {
  if (Rexw(rde)) {
    OpPinsr(A, 8, uimm0 & 1);
  } else {
    OpPinsr(A, 4, uimm0 & 3);
  }
}

void OpSseInsertps(P) {
  int i;
  u32 v;
  u8 *x;
  RequireOsz(A);
  if (IsModrmRegister(rde)) {
    v = Get32(XmmRexbRm(m, rde) + ((uimm0 >> 6) & 3) * 4);
  } else {
    v = Get32(ComputeReserveAddressRead(A, 4));
  }
  x = XmmRexrReg(m, rde);
  Put32(x + ((uimm0 >> 4) & 3) * 4, v);
  for (i = 0; i < 4; ++i) {
    if (uimm0 & (1 << i)) {
      Put32(x + i * 4, 0);
    }
  }
}

////////////////////////////////////////////////////////////////////////////////
// DOT PRODUCTS AND MPSADBW
//
// Each enabled lane's product (+0.0 for a disabled lane), then a sum, each
// step single- (double-) rounded, with x86 NaN propagation (first NaN
// operand wins). The sum is computed per result lane, in the order an Intel
// CPU uses, which is not the SDM pseudocode's: the numbers agree (addition
// commutes) but WHICH NaN reaches a result lane differs when several are.
// Measured on an Intel Core i7-8750H (firebox packages/blink64/smoke/sse4.c,
// dpps.nan/dppd.nan, 6144/6144 cases each):
//   DPPD  r[i] = t[i] + t[i^1]
//   DPPS  w[j] = t[j^1] + t[j];  r[i] = w[i] + w[i^2]

void OpSseDpps(P) {
  int i;
  u8 y[16], *x;
  union FloatPun a, b, r;
  float t[4], w[4];
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  x = XmmRexrReg(m, rde);
  for (i = 0; i < 4; ++i) {
    if (uimm0 & (16 << i)) {
      a.i = Get32(x + i * 4);
      b.i = Get32(y + i * 4);
      t[i] = FixNan2f(a.f * b.f, a.f, b.f);
    } else {
      t[i] = 0;
    }
  }
  for (i = 0; i < 4; ++i) {
    w[i] = FixNan2f(t[i ^ 1] + t[i], t[i ^ 1], t[i]);
  }
  for (i = 0; i < 4; ++i) {
    r.f = uimm0 & (1 << i) ? FixNan2f(w[i] + w[i ^ 2], w[i], w[i ^ 2]) : 0;
    Put32(x + i * 4, r.i);
  }
}

void OpSseDppd(P) {
  int i;
  u8 y[16], *x;
  union DoublePun a, b, r;
  double t[2];
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  x = XmmRexrReg(m, rde);
  for (i = 0; i < 2; ++i) {
    if (uimm0 & (16 << i)) {
      a.i = Get64(x + i * 8);
      b.i = Get64(y + i * 8);
      t[i] = FixNan2d(a.f * b.f, a.f, b.f);
    } else {
      t[i] = 0;
    }
  }
  for (i = 0; i < 2; ++i) {
    r.f = uimm0 & (1 << i) ? FixNan2d(t[i] + t[i ^ 1], t[i], t[i ^ 1]) : 0;
    Put64(x + i * 8, r.i);
  }
}

void OpSseMpsadbw(P) {
  int i, j, s, d, sum, diff;
  u8 y[16], *x, a[16];
  u16 r[8];
  RequireOsz(A);
  memcpy(y, GetXmmAddress(A), 16);
  x = XmmRexrReg(m, rde);
  memcpy(a, x, 16);
  s = (uimm0 & 3) * 4;
  d = ((uimm0 >> 2) & 1) * 4;
  for (i = 0; i < 8; ++i) {
    for (sum = j = 0; j < 4; ++j) {
      diff = a[d + i + j] - y[s + j];
      sum += diff < 0 ? -diff : diff;
    }
    r[i] = sum;
  }
  for (i = 0; i < 8; ++i) {
    Put16(x + i * 2, r[i]);
  }
}
