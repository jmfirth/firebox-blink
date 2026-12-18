/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2026 Justin Firth (Firebox)                                        │
│                                                                              │
│ Phase 1 of the ELF-performance track — libc thunk routing.  Replaces hot     │
│ libc primitives inside the Blink interpreter with direct wasm-native C       │
│ calls when the guest ELF's symbol table (or fingerprint-scan fallback)       │
│ exposes them.                                                                │
│                                                                              │
│ Phase 1   (firebox-elf-v2-phase1-thunks):                                    │
│   memcpy / memset / strlen / memcmp / strcmp                                 │
│                                                                              │
│ Phase 2 batch-2  (firebox-elf-v2-phase2-thunks-batch-2) — adds:              │
│   memchr / strchr / strncmp / strcpy / strncpy                               │
│                                                                              │
│ All thunks compose at COMPILE TIME into the Tier-1 threaded-code             │
│ dispatcher (see blink/threadedcode.c::LookupThunkAt + CompileBlock); a       │
│ matched PC becomes a single FBX_TC_KIND_THUNK block-entry — no per-          │
│ instruction dispatch tax.                                                    │
│                                                                              │
│ Design + acceptance gates: work/tracks/elf-performance/phase-1-thunking/    │
│ (Phase 1) and work/tracks/elf-performance/phase-2-hot-path-caching/         │
│ (Phase 2 dispatcher + batch-2 thunks).                                       │
│                                                                              │
│ ┌─────────────────────────────────────────────────────────────────────────┐  │
│ │ Calling convention — System V AMD64                                     │  │
│ │   arg0 = %rdi    arg1 = %rsi    arg2 = %rdx                              │  │
│ │   arg3 = %rcx    arg4 = %r8     arg5 = %r9                               │  │
│ │   ret  = %rax (64-bit)         (rdx pair for >64-bit values, unused)    │  │
│ └─────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│ Each trampoline runs on entry to its guest function, performs the operation │
│ against guest memory via the existing Blink page-walking helpers, writes    │
│ the result to %rax, then emulates `ret` by reading 8 bytes from the guest   │
│ stack at %rsp, advancing %rsp by 8, and assigning that PC to m->ip.         │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "blink/thunks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/endian.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/util.h"
#include "blink/biosrom.h"

/* ────────────────────────────────────────────────────────────────────────── */
/* firebox#T3R4 (#KPA residue) — a thunk faults where the function it stands  */
/* in for would.                                                              */
/*                                                                            */
/* A thunk replaces a libc function's body, so every guest access it makes is */
/* one that function's own loads and stores would make, and Linux answers a   */
/* bad one with SIGSEGV: si_addr the first byte that cannot be accessed,      */
/* si_code SEGV_MAPERR or SEGV_ACCERR as the page says.  The helpers here     */
/* used to return a NULL or -1 that every thunk swallowed: a memcpy, memset,  */
/* strcpy or strtok_r into a read-only page WROTE it (CopyToUser asks the     */
/* page for PAGE_U only), into an unmapped one returned as though it had      */
/* copied, and a read fault made strlen return 0 and memchr return NULL.      */
/*                                                                            */
/* Each access now goes through ResolveAddress / ResolveAddressWrite, which   */
/* throw. A thunk runs as a whole block entry with oplen 0, so m->ip is still */
/* the function's entry, and no thunk changes a register until its work is    */
/* done (only %rax, before the `ret` it emulates reads the stack): the frame  */
/* shows the call as made, and a handler that fixes the mapping and returns   */
/* re-runs the call. What the handler observes in memory depends on the       */
/* thunk. A thunk whose partial writes would change its own re-run            */
/* (memcpy/memmove over an overlap, strtok_r) checks every page it will       */
/* touch, in the order it will touch them, and then the return address its    */
/* `ret` will read, before its first store: when such a fault hits, nothing   */
/* has been written (an overlapping memmove has moved nothing). A disjoint    */
/* copy, memset or a disjoint strcpy stores as it goes, so the handler sees   */
/* every byte before the faulting page already written and none from that     */
/* page on; the re-run writes the same bytes again. musl may store in another */
/* order (its memset writes the head and tail first), so si_addr and the      */
/* bytes already written can differ from musl's within what the function      */
/* leaves unspecified; the signal and its code cannot. A read-only thunk      */
/* writes nothing and faults at the first byte it reads on a bad page. It     */
/* reads what musl reads: strstr runs musl's algorithm over guest memory, so */
/* it reads the needle only as far as the haystack lasts and the haystack up */
/* to 63 bytes past the window it is searching, as musl's two-way search     */
/* does.                                                                      */
/* ────────────────────────────────────────────────────────────────────────── */

static u8 *ThunkRead(struct Machine *m, i64 v) {
  return ResolveAddress(m, v);
}

/* Copy n bytes of guest memory at `src` into the host buffer `dst`. */
static void ThunkCopyIn(struct Machine *m, void *dst, i64 src, u64 n) {
  u8 *d = (u8 *)dst;
  while (n) {
    u64 k = 4096 - ((u64)src & 4095);
    if (k > n) k = n;
    memcpy(d, ThunkRead(m, src), (size_t)k);
    d += k;
    src += (i64)k;
    n -= k;
  }
}

/* Copy n host bytes to guest memory at `dst`, which must be writable.  ROM
 * keeps VirtualCopy's rule: the store is dropped, as the hardware drops it. */
static void ThunkCopyOut(struct Machine *m, i64 dst, const void *src, u64 n) {
  const u8 *s = (const u8 *)src;
  while (n) {
    u64 k = 4096 - ((u64)dst & 4095);
    u8 *p;
    if (k > n) k = n;
    p = ResolveAddressWrite(m, dst);
    if (!IsRomAddress(m, p)) memcpy(p, s, (size_t)k);
    s += k;
    dst += (i64)k;
    n -= k;
  }
}

/* memmove over guest memory, staged through one page-sized buffer in the
 * direction that never overwrites a source byte before reading it.  With
 * `copy` false it only resolves, in the same order, each page the copy will
 * read and write: the pre-check an overlapping move needs (see above). */
static void ThunkMovePass(struct Machine *m, i64 dst, i64 src, u64 n,
                          bool copy) {
  u8 stage[4096];
  u64 d = (u64)dst, sv = (u64)src; /* unsigned: no signed overflow */
  if (d <= sv || d - sv >= n) {
    while (n) {
      u64 ks = 4096 - (sv & 4095);
      u64 kd = 4096 - (d & 4095);
      u64 k = ks < kd ? ks : kd;
      if (k > n) k = n;
      if (copy) {
        ThunkCopyIn(m, stage, (i64)sv, k);
        ThunkCopyOut(m, (i64)d, stage, k);
      } else {
        (void)ThunkRead(m, (i64)sv);
        (void)ResolveAddressWrite(m, (i64)d);
      }
      sv += k;
      d += k;
      n -= k;
    }
  } else {
    while (n) {
      u64 se = sv + n, de = d + n;
      u64 ks = ((se - 1) & 4095) + 1;
      u64 kd = ((de - 1) & 4095) + 1;
      u64 k = ks < kd ? ks : kd;
      if (k > n) k = n;
      if (copy) {
        ThunkCopyIn(m, stage, (i64)(se - k), k);
        ThunkCopyOut(m, (i64)(de - k), stage, k);
      } else {
        /* Backward, a chunk's first access is its last byte. */
        (void)ThunkRead(m, (i64)(se - 1));
        (void)ResolveAddressWrite(m, (i64)(de - 1));
      }
      n -= k;
    }
  }
}

/* The 8 bytes the emulated `ret` will read: the last access a pre-checked
 * thunk resolves before its first store (see the fault note above). */
static void ThunkCheckRet(struct Machine *m) {
  u64 sp = Get64(m->sp);
  (void)ThunkRead(m, (i64)sp);
  (void)ThunkRead(m, (i64)(sp + 7));
}

static void ThunkMove(struct Machine *m, i64 dst, i64 src, u64 n) {
  u64 d = (u64)dst, sv = (u64)src;
  bool overlap = (sv < d && d - sv < n) || (d < sv && sv - d < n);
  if (overlap) {
    ThunkMovePass(m, dst, src, n, false);
    ThunkCheckRet(m);
  }
  ThunkMovePass(m, dst, src, n, true);
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Per-thread trace flag, lit when FIREBOX_THUNK_TRACE=1 in the environment.  */
/* Read once at System construction (or on the first dispatch if uninit) — we */
/* keep it ABI-simple: a single static int populated by FbxThunksClear().     */
/* ────────────────────────────────────────────────────────────────────────── */

static int g_thunk_trace = -1;  /* -1 = uninitialised; 0/1 once set */

static void EnsureTraceFlag(void) {
  if (g_thunk_trace == -1) {
    const char *e = getenv("FIREBOX_THUNK_TRACE");
    g_thunk_trace = (e && *e && *e != '0') ? 1 : 0;
  }
}

/* Direct stderr write — bypasses LOGF (which is compiled out in release builds)
 * so the trace flag actually surfaces something users can see. */
static void TraceLine(const char *prefix, const char *name, u64 pc) {
  char buf[128];
  int n;
  if (!g_thunk_trace) return;
  n = snprintf(buf, sizeof(buf), "%s %s @ %#llx\n", prefix, name,
               (unsigned long long)pc);
  if (n > 0) (void)write(2, buf, (size_t)n);
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Guest-stack helpers.  We do NOT use the existing Pop() because it requires */
/* a decoded instruction (struct XedDecodedInst rde).  Instead we read 8      */
/* bytes from [%rsp] directly via ThunkCopyIn, then advance %rsp by 8.        */
/* ────────────────────────────────────────────────────────────────────────── */

/* Pop the return PC off the guest stack and assign it to m->ip.  Emulates a
 * 64-bit `ret` (the only ret shape these libc functions emit). */
static void ThunkRet(struct Machine *m) {
  u64 sp;
  u8 tmp[8] = {0};
  i64 ret_pc;
  sp = Get64(m->sp);
  /* An unreadable stack faults here, as the function's `ret` would (this
   * used to return with ip unchanged, so the block re-ran the thunk forever). */
  ThunkCopyIn(m, tmp, (i64)sp, 8);
  ret_pc = (i64)Get64(tmp);
  Put64(m->sp, sp + 8);
  m->ip = ret_pc;
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Page-bounded guest-memory walkers — small wrappers that mirror the page    */
/* loop in VirtualCopy/RepMovsbEnhanced but produce *result* values instead   */
/* of byte copies.                                                            */
/* ────────────────────────────────────────────────────────────────────────── */

/* strnlen on a guest pointer, scanning up to n bytes.  Returns the number of
 * bytes before the first NUL, or `n` if none was seen.  A fault throws (see
 * the fault note at the top), as it does in every Guest* walker below. */
static i64 GuestStrnlen(struct Machine *m, i64 s, u64 n) {
  u64 walked = 0;
  while (walked < n) {
    u64 off = (u64)s & 4095;
    u64 chunk = 4096 - off;
    u64 want = n - walked;
    u64 limit = chunk < want ? chunk : want;
    u8 *host = ThunkRead(m, s);
    /* host is exactly the page-translated pointer; we may read [host, host+limit). */
    const u8 *p = host;
    const u8 *end = host + limit;
    while (p < end && *p) ++p;
    walked += (u64)(p - host);
    if (p < end) return (i64)walked;  /* hit a NUL */
    s += (i64)limit;
  }
  return (i64)walked;
}

/* strlen on a guest pointer: no cap.  A string that never terminates runs
 * into an unmapped page and faults, as musl's strlen does. */
static i64 GuestStrlen(struct Machine *m, i64 s) {
  return GuestStrnlen(m, s, ~(u64)0);
}

/* Compare two guest memory ranges of length n, byte-by-byte.  Returns the
 * traditional memcmp 3-way result (negative/zero/positive). */
static int GuestMemcmp(struct Machine *m, i64 a, i64 b, u64 n) {
  while (n) {
    u64 oa = (u64)a & 4095;
    u64 ob = (u64)b & 4095;
    u64 chunk_a = 4096 - oa;
    u64 chunk_b = 4096 - ob;
    u64 chunk = chunk_a < chunk_b ? chunk_a : chunk_b;
    if (chunk > n) chunk = n;
    u8 *ha = ThunkRead(m, a);
    u8 *hb = ThunkRead(m, b);
    int r = memcmp(ha, hb, (size_t)chunk);
    if (r) return r;
    n -= chunk;
    a += (i64)chunk;
    b += (i64)chunk;
  }
  return 0;
}

/* Scan up to n bytes of guest memory at address `s` for the first byte
 * equal to `c` (low 8 bits).  Returns the absolute guest address of the
 * match, or 0 if no match in the first n bytes.
 *
 * Matches Linux memchr(3) semantics: comparison is unsigned-char-wise. */
static i64 GuestMemchr(struct Machine *m, i64 s, u8 c, u64 n) {
  u64 walked = 0;
  i64 cur = s;
  while (walked < n) {
    u64 off = (u64)cur & 4095;
    u64 chunk = 4096 - off;
    u64 want = n - walked;
    u64 limit = chunk < want ? chunk : want;
    u8 *host = ThunkRead(m, cur);
    /* memchr returns pointer-into-buffer; use the libc primitive for the
     * inner page-bounded scan — vectorised on the host. */
    void *hit = memchr(host, (int)c, (size_t)limit);
    if (hit) {
      return cur + (i64)((const u8 *)hit - host);
    }
    walked += limit;
    cur += (i64)limit;
  }
  return 0;
}

/* Walk a guest C-string from `s` until either:
 *   - a byte equal to `c` is seen → return its guest address
 *   - a NUL is seen → if c == 0, return its address (POSIX: strchr matches
 *     NUL); otherwise return 0
 *
 * Page-bounded, like the rest of the helpers. */
static i64 GuestStrchr(struct Machine *m, i64 s, u8 c) {
  i64 cur = s;
  for (;;) {
    u64 off = (u64)cur & 4095;
    u64 limit = 4096 - off;
    u8 *host = ThunkRead(m, cur);
    u64 i;
    for (i = 0; i < limit; ++i) {
      u8 b = host[i];
      if (b == c) return cur + (i64)i;
      if (!b) {
        /* End-of-string.  POSIX: strchr(s, 0) returns pointer to the
         * terminator — but that's caught by the `b == c` branch above
         * when c == 0, so reaching here means c != 0 and we miss. */
        return 0;
      }
    }
    cur += (i64)limit;
  }
}

/* Compare up to n bytes of two guest C-strings, page-bounded.  Returns
 * memcmp-style 3-way result.  Stops at the first NUL on either side
 * (POSIX strncmp semantics) OR after n bytes. */
static int GuestStrncmp(struct Machine *m, i64 a, i64 b, u64 n) {
  while (n) {
    u64 oa = (u64)a & 4095;
    u64 ob = (u64)b & 4095;
    u64 chunk_a = 4096 - oa;
    u64 chunk_b = 4096 - ob;
    u64 chunk = chunk_a < chunk_b ? chunk_a : chunk_b;
    if (chunk > n) chunk = n;
    u8 *ha = ThunkRead(m, a);
    u8 *hb = ThunkRead(m, b);
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 ca = ha[i];
      u8 cb = hb[i];
      if (ca != cb) return (int)ca - (int)cb;
      if (!ca) return 0;  /* both reached NUL — equal */
    }
    n -= chunk;
    a += (i64)chunk;
    b += (i64)chunk;
  }
  return 0;
}

/* Copy a guest C-string from `src` to `dst` including the terminating NUL.
 * Returns the number of bytes written (string length including NUL).
 * Page-bounded; uses a small stack stage buffer so we never hold two page
 * lookups live across a ThunkCopyOut call. */
static i64 GuestStrcpy(struct Machine *m, i64 dst, i64 src) {
  i64 s = src, d = dst;
  u64 written = 0;
  for (;;) {
    u8 stage[4096];
    u64 off_s = (u64)s & 4095;
    u64 chunk_s = 4096 - off_s;
    u8 *hs = ThunkRead(m, s);
    /* Find NUL inside this source page (or chunk-end if none). */
    void *nul = memchr(hs, 0, (size_t)chunk_s);
    u64 want;
    bool terminate;
    if (nul) {
      want = (u64)((const u8 *)nul - hs) + 1;  /* include the NUL byte */
      terminate = true;
    } else {
      want = chunk_s;
      terminate = false;
    }
    /* Stage out — must not hold the source page mapping while ThunkCopyOut
     * may invalidate the page table.  4 KiB stage buffer is bounded. */
    memcpy(stage, hs, (size_t)want);
    /* Write into the dst, respecting page boundaries on the destination. */
    {
      u64 remaining = want;
      u64 staged_off = 0;
      i64 dcur = d;
      while (remaining) {
        u64 off_d = (u64)dcur & 4095;
        u64 chunk_d = 4096 - off_d;
        u64 to_write = chunk_d < remaining ? chunk_d : remaining;
        ThunkCopyOut(m, dcur, stage + staged_off, to_write);
        dcur += (i64)to_write;
        staged_off += to_write;
        remaining -= to_write;
      }
      d = dcur;
    }
    written += want;
    s += (i64)want;
    if (terminate) return (i64)written;
  }
}

/* Copy up to n bytes of a guest C-string from `src` to `dst`, NUL-padding
 * any remainder if `src` is shorter than n.  Returns 0.  Page-bounded.
 *
 * Matches POSIX strncpy:
 *   - If strlen(src) >= n: copy exactly n bytes, NO NUL terminator added.
 *   - If strlen(src) < n:  copy strlen(src) bytes then NUL-pad to n. */
static int GuestStrncpy(struct Machine *m, i64 dst, i64 src, u64 n) {
  i64 s = src, d = dst;
  bool src_exhausted = false;  /* once true, we're in the NUL-pad phase */
  while (n) {
    u8 stage[4096];
    u64 chunk;
    if (src_exhausted) {
      /* Pad with NUL — limit to dst page boundary OR remaining n. */
      u64 off_d = (u64)d & 4095;
      u64 chunk_d = 4096 - off_d;
      chunk = chunk_d < n ? chunk_d : n;
      memset(stage, 0, (size_t)chunk);
    } else {
      u64 off_s = (u64)s & 4095;
      u64 off_d = (u64)d & 4095;
      u64 chunk_s = 4096 - off_s;
      u64 chunk_d = 4096 - off_d;
      chunk = chunk_s < chunk_d ? chunk_s : chunk_d;
      if (chunk > n) chunk = n;
      u8 *hs = ThunkRead(m, s);
      /* Look for NUL inside this source chunk. */
      void *nul = memchr(hs, 0, (size_t)chunk);
      if (nul) {
        u64 strlen_in_chunk = (u64)((const u8 *)nul - hs);
        /* Copy strlen_in_chunk bytes of real source, then the NUL, then
         * fall through to NUL-pad the rest of the chunk if any. */
        memcpy(stage, hs, (size_t)strlen_in_chunk);
        /* Pad the rest of `chunk` with NULs. */
        memset(stage + strlen_in_chunk, 0,
               (size_t)(chunk - strlen_in_chunk));
        src_exhausted = true;
      } else {
        memcpy(stage, hs, (size_t)chunk);
      }
    }
    ThunkCopyOut(m, d, stage, chunk);
    d += (i64)chunk;
    s += (i64)chunk;
    n -= chunk;
  }
  return 0;
}

/* Compare two guest C-strings byte-by-byte, page-bounded.  Returns 3-way
 * result.  Walks until the first differing byte OR until one side NULs. */
static int GuestStrcmp(struct Machine *m, i64 a, i64 b) {
  for (;;) {
    u64 oa = (u64)a & 4095;
    u64 ob = (u64)b & 4095;
    u64 chunk_a = 4096 - oa;
    u64 chunk_b = 4096 - ob;
    u64 chunk = chunk_a < chunk_b ? chunk_a : chunk_b;
    u8 *ha = ThunkRead(m, a);
    u8 *hb = ThunkRead(m, b);
    const u8 *pa = ha;
    const u8 *pb = hb;
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 ca = pa[i];
      u8 cb = pb[i];
      if (ca != cb) return (int)ca - (int)cb;
      if (!ca) return 0;  /* both NUL → equal */
    }
    a += (i64)chunk;
    b += (i64)chunk;
  }
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Trampolines.  Each is a guest entry-point handler: reads args from regs,   */
/* performs the operation, writes the result to %rax, emulates ret.           */
/* ────────────────────────────────────────────────────────────────────────── */

static void ThunkMemcpy(struct Machine *m) {
  i64 dst = (i64)Get64(m->di);
  i64 src = (i64)Get64(m->si);
  u64 n = Get64(m->dx);
  if (g_thunk_trace) {
    LOGF("thunk memcpy(dst=%#llx, src=%#llx, n=%llu)",
         (long long)dst, (long long)src, (unsigned long long)n);
  }
  /* memcpy's contract is disjoint ranges, but guests call it on overlapping
   * ones anyway and real libcs still produce memmove's result; so does this.
   * (It used to stage an overlap through a malloc of n bytes and copy nothing
   * at all when that failed.) */
  if (n) ThunkMove(m, dst, src, n);
  Put64(m->ax, (u64)dst);  /* memcpy returns dst */
  ThunkRet(m);
}

static void ThunkMemset(struct Machine *m) {
  i64 dst = (i64)Get64(m->di);
  u64 c = Get64(m->si) & 0xff;
  u64 n = Get64(m->dx);
  if (g_thunk_trace) {
    LOGF("thunk memset(dst=%#llx, c=%#llx, n=%llu)",
         (long long)dst, (unsigned long long)c, (unsigned long long)n);
  }
  if (n) {
    u8 stage[4096];
    memset(stage, (int)c, sizeof(stage));
    u64 remaining = n;
    i64 d = dst;
    while (remaining) {
      u64 off = (u64)d & 4095;
      u64 chunk = 4096 - off;
      if (chunk > remaining) chunk = remaining;
      ThunkCopyOut(m, d, stage, chunk);
      d += (i64)chunk;
      remaining -= chunk;
    }
  }
  Put64(m->ax, (u64)dst);  /* memset returns dst */
  ThunkRet(m);
}

static void ThunkStrlen(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  i64 len = GuestStrlen(m, s);
  if (g_thunk_trace) {
    LOGF("thunk strlen(s=%#llx) = %lld", (long long)s, (long long)len);
  }
  Put64(m->ax, (u64)len);
  ThunkRet(m);
}

static void ThunkMemcmp(struct Machine *m) {
  i64 a = (i64)Get64(m->di);
  i64 b = (i64)Get64(m->si);
  u64 n = Get64(m->dx);
  int r = n ? GuestMemcmp(m, a, b, n) : 0;
  if (g_thunk_trace) {
    LOGF("thunk memcmp(a=%#llx, b=%#llx, n=%llu) = %d",
         (long long)a, (long long)b, (unsigned long long)n, r);
  }
  Put64(m->ax, (u64)(i64)r);
  ThunkRet(m);
}

static void ThunkStrcmp(struct Machine *m) {
  i64 a = (i64)Get64(m->di);
  i64 b = (i64)Get64(m->si);
  int r = GuestStrcmp(m, a, b);
  if (g_thunk_trace) {
    LOGF("thunk strcmp(a=%#llx, b=%#llx) = %d",
         (long long)a, (long long)b, r);
  }
  Put64(m->ax, (u64)(i64)r);
  ThunkRet(m);
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 2 batch-2 trampolines.  Same shape as the Phase 1 set: read args     */
/* from the System V AMD64 register file, perform the operation against      */
/* guest memory via Guest* helpers, write the result to %rax, emulate ret.   */
/* ────────────────────────────────────────────────────────────────────────── */

static void ThunkMemchr(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  u8 c = (u8)(Get64(m->si) & 0xff);
  u64 n = Get64(m->dx);
  /* memchr returns NULL when n == 0, regardless of buffer contents. */
  i64 hit = n ? GuestMemchr(m, s, c, n) : 0;
  if (g_thunk_trace) {
    LOGF("thunk memchr(s=%#llx, c=%#x, n=%llu) = %#llx",
         (long long)s, (unsigned)c, (unsigned long long)n,
         (long long)hit);
  }
  Put64(m->ax, (u64)hit);
  ThunkRet(m);
}

static void ThunkStrchr(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  u8 c = (u8)(Get64(m->si) & 0xff);
  i64 hit = GuestStrchr(m, s, c);
  if (g_thunk_trace) {
    LOGF("thunk strchr(s=%#llx, c=%#x) = %#llx",
         (long long)s, (unsigned)c, (long long)hit);
  }
  Put64(m->ax, (u64)hit);
  ThunkRet(m);
}

static void ThunkStrncmp(struct Machine *m) {
  i64 a = (i64)Get64(m->di);
  i64 b = (i64)Get64(m->si);
  u64 n = Get64(m->dx);
  int r = n ? GuestStrncmp(m, a, b, n) : 0;
  if (g_thunk_trace) {
    LOGF("thunk strncmp(a=%#llx, b=%#llx, n=%llu) = %d",
         (long long)a, (long long)b, (unsigned long long)n, r);
  }
  Put64(m->ax, (u64)(i64)r);
  ThunkRet(m);
}

static void ThunkStrcpy(struct Machine *m) {
  i64 dst = (i64)Get64(m->di);
  i64 src = (i64)Get64(m->si);
  /* strcpy semantics: undefined on overlap — but real-world libcs still
   * produce a sane forward copy.  GuestStrcpy walks the source and writes
   * via 4KiB-staged ThunkCopyOut, which is forward-direction-safe even on
   * overlap as long as dst <= src.  Don't try to defend against UB beyond
   * what the libc primitive itself defends against: an overlapping strcpy
   * that faults part-way is not re-run faithfully (the fault note above
   * covers the disjoint case). */
  (void)GuestStrcpy(m, dst, src);
  if (g_thunk_trace) {
    LOGF("thunk strcpy(dst=%#llx, src=%#llx)",
         (long long)dst, (long long)src);
  }
  Put64(m->ax, (u64)dst);
  ThunkRet(m);
}

static void ThunkStrncpy(struct Machine *m) {
  i64 dst = (i64)Get64(m->di);
  i64 src = (i64)Get64(m->si);
  u64 n = Get64(m->dx);
  if (n) (void)GuestStrncpy(m, dst, src, n);
  if (g_thunk_trace) {
    LOGF("thunk strncpy(dst=%#llx, src=%#llx, n=%llu)",
         (long long)dst, (long long)src, (unsigned long long)n);
  }
  Put64(m->ax, (u64)dst);
  ThunkRet(m);
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 2 batch-3 trampolines — strnlen, strcasecmp, strncasecmp, strstr,    */
/* memmove.  Same dispatch shape as the Phase 1 / batch-2 set: read args from */
/* the System V AMD64 register file, perform the operation against guest      */
/* memory via Guest* helpers (or libc primitives over ThunkRead chunks),      */
/* write the result to %rax, emulate ret.                                     */
/* ────────────────────────────────────────────────────────────────────────── */

static void ThunkStrnlen(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  u64 n = Get64(m->si);
  /* POSIX strnlen: return min(strlen(s), n).  GuestStrnlen already caps the
   * walk at the provided n, returning the number of bytes before the first
   * NUL, or n if none found in the window. */
  i64 len = n ? GuestStrnlen(m, s, n) : 0;
  if (g_thunk_trace) {
    LOGF("thunk strnlen(s=%#llx, n=%llu) = %lld",
         (long long)s, (unsigned long long)n, (long long)len);
  }
  Put64(m->ax, (u64)len);
  ThunkRet(m);
}

/* ASCII tolower — matches musl's tolower(): ((c-'A') < 26) ? c|0x20 : c.
 * Locale-independent for the ASCII subset, which is what the bench corpus
 * exercises (busybox grep -i / sort -f on UTF-8 data still uses byte-wise
 * comparison after tolower).  Mirrors the inlined 4-instruction primitive at
 * 0x4d60cc in the bench-corpus busybox — single host call instead of the 4
 * x86 instructions × 4 calls = 16 ops per loop iteration. */
static inline u8 AsciiTolower(u8 c) {
  return (u8)((c - (u8)'A') < 26 ? c | 0x20 : c);
}

/* Walk two guest C-strings comparing ASCII-tolower(*l) vs ASCII-tolower(*r).
 * Returns musl's 3-way result: tolower(*l) - tolower(*r) after the loop, where
 * the loop stops at the first NUL on either side OR the first differing pair.
 * Page-bounded. */
static int GuestStrcasecmp(struct Machine *m, i64 l, i64 r) {
  for (;;) {
    u64 ol = (u64)l & 4095;
    u64 or_ = (u64)r & 4095;
    u64 chunk_l = 4096 - ol;
    u64 chunk_r = 4096 - or_;
    u64 chunk = chunk_l < chunk_r ? chunk_l : chunk_r;
    u8 *hl = ThunkRead(m, l);
    u8 *hr = ThunkRead(m, r);
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 cl = hl[i];
      u8 cr = hr[i];
      if (!cl || !cr) {
        /* Loop ends here in musl; return tolower(cl) - tolower(cr). */
        return (int)AsciiTolower(cl) - (int)AsciiTolower(cr);
      }
      if (cl != cr) {
        u8 tl = AsciiTolower(cl);
        u8 tr = AsciiTolower(cr);
        if (tl != tr) return (int)tl - (int)tr;
      }
    }
    l += (i64)chunk;
    r += (i64)chunk;
  }
}

/* As GuestStrcasecmp but bounded by `n` bytes.  Matches musl's strncasecmp:
 * the post-loop return is tolower(*l) - tolower(*r) at whichever byte the loop
 * stopped on (NUL on either side, n exhausted, or first case-insensitive
 * difference). */
static int GuestStrncasecmp(struct Machine *m, i64 l, i64 r, u64 n) {
  while (n) {
    u64 ol = (u64)l & 4095;
    u64 or_ = (u64)r & 4095;
    u64 chunk_l = 4096 - ol;
    u64 chunk_r = 4096 - or_;
    u64 chunk = chunk_l < chunk_r ? chunk_l : chunk_r;
    if (chunk > n) chunk = n;
    u8 *hl = ThunkRead(m, l);
    u8 *hr = ThunkRead(m, r);
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 cl = hl[i];
      u8 cr = hr[i];
      if (!cl || !cr) {
        return (int)AsciiTolower(cl) - (int)AsciiTolower(cr);
      }
      if (cl != cr) {
        u8 tl = AsciiTolower(cl);
        u8 tr = AsciiTolower(cr);
        if (tl != tr) return (int)tl - (int)tr;
      }
    }
    n -= chunk;
    l += (i64)chunk;
    r += (i64)chunk;
  }
  /* n exhausted with all bytes case-equal → 0.  musl's return-after-loop
   * would also be 0 here because both pointers are advanced by the same n
   * and neither side has been observed to NUL. */
  return 0;
}

static void ThunkStrcasecmp(struct Machine *m) {
  i64 a = (i64)Get64(m->di);
  i64 b = (i64)Get64(m->si);
  int r = GuestStrcasecmp(m, a, b);
  if (g_thunk_trace) {
    LOGF("thunk strcasecmp(a=%#llx, b=%#llx) = %d",
         (long long)a, (long long)b, r);
  }
  Put64(m->ax, (u64)(i64)r);
  ThunkRet(m);
}

static void ThunkStrncasecmp(struct Machine *m) {
  i64 a = (i64)Get64(m->di);
  i64 b = (i64)Get64(m->si);
  u64 n = Get64(m->dx);
  int r = n ? GuestStrncasecmp(m, a, b, n) : 0;
  if (g_thunk_trace) {
    LOGF("thunk strncasecmp(a=%#llx, b=%#llx, n=%llu) = %d",
         (long long)a, (long long)b, (unsigned long long)n, r);
  }
  Put64(m->ax, (u64)(i64)r);
  ThunkRet(m);
}

/* GuestStrstr — musl's strstr (src/string/strstr.c, 1.2.x), line for line,
 * over guest memory.  The guest libc is musl, and its answer AND the bytes it
 * reads to get there are what a program observes: which byte faults, if any,
 * when a string is unterminated or runs into an unreadable page.  So this
 * reads exactly the bytes musl reads, in musl's order: the needle only as far
 * as the haystack lasts (twoway's `n[l] && h[l]`), and the haystack up to 63
 * bytes past the current window (twoway's `memchr(z, 0, l | 63)`).  A byte
 * read is resolved at its own address, so a fault's si_addr is the byte musl
 * would have faulted on.  musl's word-at-a-time strchr and memchr read
 * aligned words, which never cross a page, so reading their bytes one at a
 * time touches the same pages in the same order.  No cap, no heap. */
struct ThunkPage {
  u64 base; /* guest page cached in `host`; ~0 when none */
  u8 *host;
};

static inline u8 ThunkByte(struct Machine *m, struct ThunkPage *c, u64 a) {
  if ((a & ~(u64)4095) != c->base) {
    c->host = ThunkRead(m, (i64)a) - (a & 4095);
    c->base = a & ~(u64)4095;
  }
  return c->host[a & 4095];
}

#define FBX_SS_MAX(a, b) ((a) > (b) ? (a) : (b))
#define FBX_SS_BITOP(a, b, op) \
  ((a)[(size_t)(b) / (8 * sizeof *(a))] op(size_t) 1 \
   << ((size_t)(b) % (8 * sizeof *(a))))

static u64 GuestTwowayStrstr(struct Machine *m, struct ThunkPage *hc,
                             struct ThunkPage *nc, u64 h, u64 n) {
#define H(i) ThunkByte(m, hc, h + (u64)(i))
#define N(i) ThunkByte(m, nc, n + (u64)(i))
  u64 z;
  size_t l, ip, jp, k, p, ms, p0, mem, mem0;
  size_t byteset[32 / sizeof(size_t)] = {0};
  size_t shift[256];

  /* Computing length of needle and fill shift table */
  for (l = 0; N(l) && H(l); l++)
    FBX_SS_BITOP(byteset, N(l), |=), shift[N(l)] = l + 1;
  if (N(l)) return 0; /* hit the end of h */

  /* Compute maximal suffix */
  ip = -1;
  jp = 0;
  k = p = 1;
  while (jp + k < l) {
    if (N(ip + k) == N(jp + k)) {
      if (k == p) {
        jp += p;
        k = 1;
      } else
        k++;
    } else if (N(ip + k) > N(jp + k)) {
      jp += k;
      k = 1;
      p = jp - ip;
    } else {
      ip = jp++;
      k = p = 1;
    }
  }
  ms = ip;
  p0 = p;

  /* And with the opposite comparison */
  ip = -1;
  jp = 0;
  k = p = 1;
  while (jp + k < l) {
    if (N(ip + k) == N(jp + k)) {
      if (k == p) {
        jp += p;
        k = 1;
      } else
        k++;
    } else if (N(ip + k) < N(jp + k)) {
      jp += k;
      k = 1;
      p = jp - ip;
    } else {
      ip = jp++;
      k = p = 1;
    }
  }
  if (ip + 1 > ms + 1)
    ms = ip;
  else
    p = p0;

  /* Periodic needle?  (musl: memcmp(n, n+p, ms+1), bytewise, in order) */
  {
    size_t i;
    int differ = 0;
    for (i = 0; i < ms + 1; i++) {
      if (N(i) != N(p + i)) {
        differ = 1;
        break;
      }
    }
    if (differ) {
      mem0 = 0;
      p = FBX_SS_MAX(ms, l - ms - 1) + 1;
    } else
      mem0 = l - p;
  }
  mem = 0;

  /* Initialize incremental end-of-haystack pointer */
  z = h;

  /* Search loop */
  for (;;) {
    /* Update incremental end-of-haystack pointer */
    if (z - h < l) {
      /* Fast estimate for MAX(l,63) */
      size_t grow = l | 63;
      u64 z2 = (u64)GuestMemchr(m, (i64)z, 0, grow);
      if (z2) {
        z = z2;
        if (z - h < l) return 0;
      } else
        z += grow;
    }

    /* Check last byte first; advance by shift on mismatch */
    if (FBX_SS_BITOP(byteset, H(l - 1), &)) {
      k = l - shift[H(l - 1)];
      if (k) {
        if (k < mem) k = mem;
        h += k;
        mem = 0;
        continue;
      }
    } else {
      h += l;
      mem = 0;
      continue;
    }

    /* Compare right half */
    for (k = FBX_SS_MAX(ms + 1, mem); N(k) && N(k) == H(k); k++) {
    }
    if (N(k)) {
      h += k - ms;
      mem = 0;
      continue;
    }
    /* Compare left half */
    for (k = ms + 1; k > mem && N(k - 1) == H(k - 1); k--) {
    }
    if (k <= mem) return h;
    h += p;
    mem = mem0;
  }
#undef H
#undef N
}

static i64 GuestStrstrMusl(struct Machine *m, i64 haystack, i64 needle) {
  struct ThunkPage hc = {~(u64)0, NULL}, nc = {~(u64)0, NULL};
  u64 h = (u64)haystack, n = (u64)needle;
  u8 n0 = ThunkByte(m, &nc, n);
  /* Return immediately on empty needle */
  if (!n0) return haystack;
  /* Use faster algorithms for short needles */
  h = (u64)GuestStrchr(m, (i64)h, n0);
  if (!h || !ThunkByte(m, &nc, n + 1)) return (i64)h;
  if (!ThunkByte(m, &hc, h + 1)) return 0;
  if (!ThunkByte(m, &nc, n + 2)) { /* twobyte_strstr */
    u16 nw = (u16)(n0 << 8 | ThunkByte(m, &nc, n + 1));
    u16 hw = (u16)(ThunkByte(m, &hc, h) << 8 | ThunkByte(m, &hc, h + 1));
    for (h++; ThunkByte(m, &hc, h) && hw != nw;
         hw = (u16)(hw << 8 | ThunkByte(m, &hc, ++h))) {
    }
    return ThunkByte(m, &hc, h) ? (i64)(h - 1) : 0;
  }
  if (!ThunkByte(m, &hc, h + 2)) return 0;
  if (!ThunkByte(m, &nc, n + 3)) { /* threebyte_strstr */
    u32 nw = (u32)n0 << 24 | (u32)ThunkByte(m, &nc, n + 1) << 16 |
             (u32)ThunkByte(m, &nc, n + 2) << 8;
    u32 hw = (u32)ThunkByte(m, &hc, h) << 24 |
             (u32)ThunkByte(m, &hc, h + 1) << 16 |
             (u32)ThunkByte(m, &hc, h + 2) << 8;
    for (h += 2; ThunkByte(m, &hc, h) && hw != nw;
         hw = (hw | ThunkByte(m, &hc, ++h)) << 8) {
    }
    return ThunkByte(m, &hc, h) ? (i64)(h - 2) : 0;
  }
  if (!ThunkByte(m, &hc, h + 3)) return 0;
  if (!ThunkByte(m, &nc, n + 4)) { /* fourbyte_strstr */
    u32 nw = (u32)n0 << 24 | (u32)ThunkByte(m, &nc, n + 1) << 16 |
             (u32)ThunkByte(m, &nc, n + 2) << 8 | ThunkByte(m, &nc, n + 3);
    u32 hw = (u32)ThunkByte(m, &hc, h) << 24 |
             (u32)ThunkByte(m, &hc, h + 1) << 16 |
             (u32)ThunkByte(m, &hc, h + 2) << 8 | ThunkByte(m, &hc, h + 3);
    for (h += 3; ThunkByte(m, &hc, h) && hw != nw;
         hw = hw << 8 | ThunkByte(m, &hc, ++h)) {
    }
    return ThunkByte(m, &hc, h) ? (i64)(h - 3) : 0;
  }
  return (i64)GuestTwowayStrstr(m, &hc, &nc, h, n);
}
#undef FBX_SS_MAX
#undef FBX_SS_BITOP

/* The same answer at memmem speed, when nothing musl would read can fault.
 * GuestStrstrMusl's reads are what a program observes only when one of them
 * faults; otherwise its answer is strstr's, which any correct search gives.
 * So this searches with the host's memmem over a page window (the last
 * nlen-1 bytes read + the next page up to its NUL), probing each page with
 * GetAddress, which is ResolveAddress without the throw, and gives up (false)
 * on the first unreadable page it would touch.  It reads a superset of the
 * pages musl reads: the needle up to its NUL (musl: at most that), the
 * haystack to its NUL when there is no match (musl: the same), and on a match
 * at p, every page up to p + l + (l | 63) or the NUL (musl reads below that:
 * two-way's look-ahead `memchr(z, 0, l | 63)` runs only while z < h + l, and
 * h <= p; the 2/3/4-byte loops read nothing past p + l).  If all of them are
 * readable, musl faults on none and returns this answer.  A needle over 4 KiB
 * goes to the port. */
#define FBX_STRSTR_STAGE 4096u
static bool GuestStrstrFast(struct Machine *m, i64 haystack, i64 needle,
                            i64 *out) {
  u8 nst[FBX_STRSTR_STAGE + 1];
  u8 win[2 * FBX_STRSTR_STAGE];
  u64 nlen = 0, wlen = 0;
  u64 cur = (u64)needle;
  u64 base = (u64)haystack; /* guest address of win[0] */
  for (;;) {
    u64 chunk = 4096 - (cur & 4095);
    u8 *p = GetAddress(m, (i64)cur);
    u8 *nul;
    if (!p) return false;
    if (chunk > FBX_STRSTR_STAGE + 1 - nlen) chunk = FBX_STRSTR_STAGE + 1 - nlen;
    nul = (u8 *)memchr(p, 0, (size_t)chunk);
    memcpy(nst + nlen, p, (size_t)(nul ? (u64)(nul - p) : chunk));
    if (nul) {
      nlen += (u64)(nul - p);
      break;
    }
    nlen += chunk;
    cur += chunk;
    if (nlen > FBX_STRSTR_STAGE) return false;
  }
  if (nlen == 0) {
    *out = haystack;
    return true;
  }
  cur = (u64)haystack;
  for (;;) {
    u64 chunk = 4096 - (cur & 4095);
    u8 *h = GetAddress(m, (i64)cur);
    u8 *nul, *hit;
    u64 take;
    if (!h) return false;
    nul = (u8 *)memchr(h, 0, (size_t)chunk);
    take = nul ? (u64)(nul - h) : chunk;
    memcpy(win + wlen, h, (size_t)take);
    wlen += take;
    hit = (u8 *)memmem(win, (size_t)wlen, nst, (size_t)nlen);
    if (hit) {
      u64 at = base + (u64)(hit - win);
      u64 end = at + nlen + (nlen >= 5 ? (nlen | 63) : 0);
      u64 q = cur + take; /* first byte not yet probed */
      while (!nul && q < end) {
        u64 c2 = 4096 - (q & 4095);
        u8 *g = GetAddress(m, (i64)q);
        if (!g) return false;
        if (memchr(g, 0, (size_t)c2)) break;
        q += c2;
      }
      *out = (i64)at;
      return true;
    }
    if (nul) {
      *out = 0;
      return true;
    }
    cur += take;
    if (wlen > nlen - 1) {
      u64 keep = nlen - 1;
      memmove(win, win + (wlen - keep), (size_t)keep);
      base += wlen - keep;
      wlen = keep;
    }
  }
}

static i64 GuestStrstr(struct Machine *m, i64 haystack, i64 needle) {
  i64 r;
  if (GuestStrstrFast(m, haystack, needle, &r)) return r;
  return GuestStrstrMusl(m, haystack, needle);
}

static void ThunkStrstr(struct Machine *m) {
  i64 haystack = (i64)Get64(m->di);
  i64 needle = (i64)Get64(m->si);
  i64 hit = GuestStrstr(m, haystack, needle);
  if (g_thunk_trace) {
    LOGF("thunk strstr(h=%#llx, n=%#llx) = %#llx",
         (long long)haystack, (long long)needle, (long long)hit);
  }
  Put64(m->ax, (u64)hit);
  ThunkRet(m);
}

/* memmove — handles overlapping ranges correctly.  Differs from memcpy in
 * two scenarios:
 *   1. dst > src AND ranges overlap → copy backwards
 *   2. otherwise → forward copy is safe (memcpy semantics)
 *
 * ThunkMove copies a page at a time in whichever of those two directions
 * keeps every source byte intact until it is read, so memmove and memcpy
 * share it.  The win is the host call replacing the interpreted x86 unwind / `rep movsb`
 * machinery in musl's hand-asm memmove. */
static void ThunkMemmove(struct Machine *m) {
  i64 dst = (i64)Get64(m->di);
  i64 src = (i64)Get64(m->si);
  u64 n = Get64(m->dx);
  if (g_thunk_trace) {
    LOGF("thunk memmove(dst=%#llx, src=%#llx, n=%llu)",
         (long long)dst, (long long)src, (unsigned long long)n);
  }
  if (n) ThunkMove(m, dst, src, n);
  Put64(m->ax, (u64)dst);  /* memmove returns dst */
  ThunkRet(m);
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 1 EXHAUSTIVE SWEEP (#564) — close the remaining bounded CPU-hot      */
/* libc surface in one batch.  Handlers below: strrchr, strspn, strcspn,      */
/* strpbrk, strtok_r, memrchr.  Same dispatch shape as every other Thunk*:    */
/* read args from the System V AMD64 register file, perform the operation     */
/* against guest memory via Guest* helpers / libc primitives over             */
/* ThunkRead chunks, write the result to %rax, emulate ret.                   */
/*                                                                            */
/* Deliberately OUT of scope:                                                 */
/*   - strtok (legacy single-thread variant with static state).  busybox      */
/*     uses strtok_r directly; strtok deduplicates to a static state slot     */
/*     owned by the guest, so a host-side trampoline can't faithfully         */
/*     maintain its semantics across multiple in-flight thunked calls.        */
/*   - strdup / strndup.  Both internally call guest malloc(); the returned   */
/*     pointer MUST come from the guest heap so the guest can free() it.      */
/*     A host-side thunk can't make a synchronous re-entry into guest         */
/*     malloc() (we'd have to schedule the guest to run, then resume on       */
/*     return — which is exactly the "interpret strdup's body normally" path  */
/*     we'd be trying to skip).  The internal strlen + memcpy calls already   */
/*     get thunked (Phase 1 + Phase 2 batch-3), so the function-level wrap    */
/*     gains are marginal compared to the unavoidable malloc round-trip.      */
/*   - memcmp.  Not present as a standalone symbol in the Alpine bench-       */
/*     fixture busybox (gcc-12 inlined every callsite at -Os via              */
/*     __builtin_memcmp); a fingerprint would silently miss.  The handler     */
/*     remains in kRegistry for .symtab-path dispatch (Phase 1).              */
/* ────────────────────────────────────────────────────────────────────────── */

/* memrchr — scan up to n bytes from the END of a guest buffer for the first
 * (rightmost) byte equal to `c`.  Returns the guest address of the match, or
 * 0 if no match.  Page-bounded backward walk.
 *
 * We walk backwards page-by-page from the end.  Page boundary going backward:
 * given pointer p, the previous-page boundary is `p & ~4095` (start of p's
 * page); we can read [page_start, p) safely with one ThunkRead of that page.
 * Loop: while n > 0, identify the page-bounded chunk at the current end, scan
 * for c, advance to the previous chunk if no hit. */
static i64 GuestMemrchr(struct Machine *m, i64 s, u8 c, u64 n) {
  if (n == 0) return 0;
  i64 cur = s + (i64)n;  /* one-past-the-end */
  u64 remaining = n;
  while (remaining) {
    /* Pointer to the LAST byte in the current scan (cur - 1).  Identify how
     * many bytes share its page with us, capped at remaining. */
    i64 last = cur - 1;
    u64 last_off = (u64)last & 4095;     /* offset within page */
    u64 chunk = last_off + 1;            /* bytes from page_start..last+1 */
    if (chunk > remaining) chunk = remaining;
    i64 page_start = last - (i64)(chunk - 1);
    /* Resolved at `last`, the first byte a backward scan reads. */
    u8 *host = ThunkRead(m, last) - (chunk - 1);
    /* Scan host[0..chunk) for the LAST occurrence of c. */
    size_t i;
    for (i = chunk; i > 0; --i) {
      if (host[i - 1] == c) {
        return page_start + (i64)(i - 1);
      }
    }
    cur = page_start;
    remaining -= chunk;
  }
  return 0;
}

static void ThunkMemrchr(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  u8 c = (u8)(Get64(m->si) & 0xff);
  u64 n = Get64(m->dx);
  i64 hit = GuestMemrchr(m, s, c, n);
  if (g_thunk_trace) {
    LOGF("thunk memrchr(s=%#llx, c=%#x, n=%llu) = %#llx",
         (long long)s, (unsigned)c, (unsigned long long)n, (long long)hit);
  }
  Put64(m->ax, (u64)hit);
  ThunkRet(m);
}

/* strrchr — find the LAST occurrence of c in a C-string.  POSIX special case:
 * strrchr(s, 0) returns a pointer to the terminator.  musl is implemented as
 * `memrchr(s, c, strlen(s) + 1)`. */
static void ThunkStrrchr(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  u8 c = (u8)(Get64(m->si) & 0xff);
  i64 len = GuestStrlen(m, s);
  i64 hit = GuestMemrchr(m, s, c, (u64)len + 1);
  if (g_thunk_trace) {
    LOGF("thunk strrchr(s=%#llx, c=%#x) = %#llx",
         (long long)s, (unsigned)c, (long long)hit);
  }
  Put64(m->ax, (u64)hit);
  ThunkRet(m);
}

/* Build a 256-bit "byte-set" bitmap from a guest C-string of accept/reject
 * chars.  Used by strspn/strcspn/strpbrk/strtok_r.  Sets bit `b` for every
 * byte `b` that appears in `set` (NUL-terminated, page-bounded).  `bits` must
 * be 32 bytes. */
static void GuestBuildByteSet(struct Machine *m, i64 set, u8 bits[32]) {
  memset(bits, 0, 32);
  i64 cur = set;
  for (;;) {
    u64 off = (u64)cur & 4095;
    u64 chunk = 4096 - off;
    u8 *host = ThunkRead(m, cur);
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 b = host[i];
      if (!b) return;  /* NUL terminator → set complete */
      bits[b >> 3] |= (u8)(1u << (b & 7));
    }
    cur += (i64)chunk;
  }
}

/* Walk a guest C-string returning the length of the initial run of chars
 * that ARE in `bits` (strspn semantics).  Page-bounded.  Returns the count of
 * bytes before the first byte NOT in `bits` (or before the terminating NUL).
 */
static i64 GuestSpanIn(struct Machine *m, i64 s, const u8 bits[32]) {
  u64 count = 0;
  i64 cur = s;
  for (;;) {
    u64 off = (u64)cur & 4095;
    u64 chunk = 4096 - off;
    u8 *host = ThunkRead(m, cur);
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 b = host[i];
      if (!b) return (i64)(count + i);
      if (!(bits[b >> 3] & (1u << (b & 7)))) return (i64)(count + i);
    }
    count += chunk;
    cur += (i64)chunk;
  }
}

/* Walk a guest C-string returning the length of the initial run of chars
 * that are NOT in `bits` (strcspn semantics).  Page-bounded. */
static i64 GuestSpanOut(struct Machine *m, i64 s, const u8 bits[32]) {
  u64 count = 0;
  i64 cur = s;
  for (;;) {
    u64 off = (u64)cur & 4095;
    u64 chunk = 4096 - off;
    u8 *host = ThunkRead(m, cur);
    u64 i;
    for (i = 0; i < chunk; ++i) {
      u8 b = host[i];
      if (!b) return (i64)(count + i);
      if (bits[b >> 3] & (1u << (b & 7))) return (i64)(count + i);
    }
    count += chunk;
    cur += (i64)chunk;
  }
}

static void ThunkStrspn(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  i64 set = (i64)Get64(m->si);
  u8 bits[32];
  i64 len = 0;
  /* An empty set spans nothing: musl and glibc return 0 without reading s,
   * so a bad s must not fault here. */
  if (*ThunkRead(m, set)) {
    GuestBuildByteSet(m, set, bits);
    len = GuestSpanIn(m, s, bits);
  }
  if (g_thunk_trace) {
    LOGF("thunk strspn(s=%#llx, set=%#llx) = %lld",
         (long long)s, (long long)set, (long long)len);
  }
  Put64(m->ax, (u64)len);
  ThunkRet(m);
}

static void ThunkStrcspn(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  i64 set = (i64)Get64(m->si);
  u8 bits[32];
  GuestBuildByteSet(m, set, bits);
  i64 len = GuestSpanOut(m, s, bits);
  if (g_thunk_trace) {
    LOGF("thunk strcspn(s=%#llx, set=%#llx) = %lld",
         (long long)s, (long long)set, (long long)len);
  }
  Put64(m->ax, (u64)len);
  ThunkRet(m);
}

/* strpbrk — return pointer to FIRST byte of `s` that's in `accept`, or NULL
 * if none.  Equivalent to: p = s + strcspn(s, accept); return *p ? p : NULL. */
static void ThunkStrpbrk(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  i64 set = (i64)Get64(m->si);
  u8 bits[32];
  i64 hit = 0;
  GuestBuildByteSet(m, set, bits);
  {
    /* Check whether the stop char was a hit (in set) vs NUL.  Re-read the
     * one byte at s+len. */
    i64 p = s + GuestSpanOut(m, s, bits);
    if (*ThunkRead(m, p)) hit = p;
  }
  if (g_thunk_trace) {
    LOGF("thunk strpbrk(s=%#llx, set=%#llx) = %#llx",
         (long long)s, (long long)set, (long long)hit);
  }
  Put64(m->ax, (u64)hit);
  ThunkRet(m);
}

/* strtok_r — reentrant tokenizer.  Args: (s, sep, &state).  If s is NULL,
 * resume from *state.  Returns ptr to next token (zero-terminated in place) or
 * NULL when exhausted; updates *state to point past the terminator we wrote.
 *
 * Implementation mirrors musl's strtok_r.c semantics:
 *   1. If s == NULL: s = *state.  If still NULL: return NULL.
 *   2. s += strspn(s, sep) — skip leading separators.
 *   3. If *s == NUL: *state = s; return NULL.
 *   4. end = s + strcspn(s, sep) — find end-of-token.
 *   5. If *end: write NUL into *end; *state = end + 1.
 *      Else: *state = end (NUL already there).
 *   6. Return s. */
static void ThunkStrtokR(struct Machine *m) {
  i64 s = (i64)Get64(m->di);
  i64 sep = (i64)Get64(m->si);
  i64 statep = (i64)Get64(m->dx);
  i64 result = 0;
  u8 bits[32];
  i64 cspn, end;
  /* Resume from state if s is NULL. */
  if (s == 0) {
    u8 sbuf[8];
    ThunkCopyIn(m, sbuf, statep, 8);
    s = (i64)Get64(sbuf);
    if (s == 0) goto done;
  }
  GuestBuildByteSet(m, sep, bits);
  /* Skip leading separators. */
  s += GuestSpanIn(m, s, bits);
  /* If exhausted, store NULL and return NULL. */
  if (*ThunkRead(m, s) == 0) {
    u8 zero[8] = {0};
    (void)ResolveAddressWrite(m, statep);
    (void)ResolveAddressWrite(m, statep + 7);
    ThunkCheckRet(m);
    ThunkCopyOut(m, statep, zero, 8);
    goto done;
  }
  /* Find end of token. */
  cspn = GuestSpanOut(m, s, bits);
  end = s + cspn;
  /* Terminate in place if not already at NUL, then advance state.  musl
   * stores *state first and the terminator second; on hardware a fault on
   * the terminator re-runs only that store.  A thunk's fault re-runs the
   * whole call, and a resumed call (s == NULL) re-reads *state, so both
   * stores are checked before either is made: a handler sees neither
   * (musl's would see *state already set), and the re-run computes what the
   * uninterrupted call would have (see the fault note at the top). */
  {
    u8 next_state_buf[8] = {0};
    bool cut = *ThunkRead(m, end) != 0;
    if (cut) (void)ResolveAddressWrite(m, end);
    (void)ResolveAddressWrite(m, statep);
    (void)ResolveAddressWrite(m, statep + 7);
    ThunkCheckRet(m);
    if (cut) {
      u8 zero = 0;
      ThunkCopyOut(m, end, &zero, 1);
      Put64(next_state_buf, (u64)(end + 1));
    }
    /* else *state = NULL, as musl's `else *p = 0` */
    ThunkCopyOut(m, statep, next_state_buf, 8);
  }
  result = s;
done:
  if (g_thunk_trace) {
    LOGF("thunk strtok_r(s=%#llx, sep=%#llx, st=%#llx) = %#llx",
         (long long)Get64(m->di), (long long)sep, (long long)statep,
         (long long)result);
  }
  Put64(m->ax, (u64)result);
  ThunkRet(m);
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Registry — the fixed set of names we know how to handle.                   */
/* Names match the System V libc ABI; statically-linked binaries always       */
/* carry these in their .symtab (we'd also catch them in .dynsym).            */
/* ────────────────────────────────────────────────────────────────────────── */

struct ThunkRegistryEntry {
  const char *name;
  void (*trampoline)(struct Machine *);
};

static const struct ThunkRegistryEntry kRegistry[] = {
    /* Phase 1 (firebox-elf-v2-phase1-thunks @ cc58fbc). */
    {"memcpy", ThunkMemcpy},
    {"memset", ThunkMemset},
    {"strlen", ThunkStrlen},
    {"memcmp", ThunkMemcmp},
    {"strcmp", ThunkStrcmp},
    /* Phase 2 batch-2 (firebox-elf-v2-phase2-thunks-batch-2).  Same
     * dispatch shape; all compose at compile time into the threaded-code
     * dispatcher via LookupThunkAt in blink/threadedcode.c. */
    {"memchr", ThunkMemchr},
    {"strchr", ThunkStrchr},
    {"strncmp", ThunkStrncmp},
    {"strcpy", ThunkStrcpy},
    {"strncpy", ThunkStrncpy},
    /* Phase 2 batch-3 (firebox-elf-v2-phase2-batch-3-thunks).  Same
     * dispatch shape.  Covers bounded-length probes (strnlen), case-
     * insensitive compare (strcasecmp/strncasecmp), substring search
     * (strstr), and overlap-correct copy (memmove).  All wired into
     * LookupThunkAt automatically via the kRegistry table. */
    {"strnlen", ThunkStrnlen},
    {"strcasecmp", ThunkStrcasecmp},
    {"strncasecmp", ThunkStrncasecmp},
    {"strstr", ThunkStrstr},
    {"memmove", ThunkMemmove},
    /* Phase 1 EXHAUSTIVE SWEEP — #564 (firebox-elf-v2-phase2-batch-4-
     * thunks).  Closes the remaining bounded CPU-hot libc surface:
     * memrchr (Linux extension; backwards scan), strrchr (musl tail-calls
     * memrchr internally), strspn / strcspn / strpbrk (32-byte bitmap
     * scans of an accept/reject set), strtok_r (reentrant tokenizer
     * built on strspn + strcspn).  See the lengthy header comment block
     * above for the strtok/strdup/strndup/memcmp deliberate-skip rationale. */
    {"memrchr", ThunkMemrchr},
    {"strrchr", ThunkStrrchr},
    {"strspn", ThunkStrspn},
    {"strcspn", ThunkStrcspn},
    {"strpbrk", ThunkStrpbrk},
    {"strtok_r", ThunkStrtokR},
    {0, 0},
};

static const struct ThunkRegistryEntry *LookupRegistry(const char *name) {
  int i;
  for (i = 0; kRegistry[i].name; ++i) {
    if (!strcmp(name, kRegistry[i].name)) return &kRegistry[i];
  }
  return 0;
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Public API                                                                 */
/* ────────────────────────────────────────────────────────────────────────── */

void FbxThunksClear(struct System *sys) {
  EnsureTraceFlag();
  memset(&sys->thunks, 0, sizeof(sys->thunks));
}

static void RecordEntry(struct FbxThunks *t, u64 pc, const char *name,
                        void (*tramp)(struct Machine *)) {
  int i;
  if (t->count >= FBX_MAX_THUNKS) return;
  /* Dedup: if we already have this name (from .symtab and .dynsym both),
   * keep the first.  PC must match — if not, we trust .symtab over .dynsym
   * (rare; ELF spec is firm that both refer to the same vaddr). */
  for (i = 0; i < t->count; ++i) {
    if (!strcmp(t->entries[i].name, name)) return;
  }
  t->entries[t->count].pc = pc;
  t->entries[t->count].trampoline = tramp;
  t->entries[t->count].name = name;  /* string lives in .rodata (kRegistry) */
  if (!t->count || pc < t->min_pc) t->min_pc = pc;
  if (!t->count || pc > t->max_pc) t->max_pc = pc;
  ++t->count;
}

bool FbxThunksRegisterByName(struct System *sys, const char *name, u64 pc) {
  const struct ThunkRegistryEntry *e = LookupRegistry(name);
  if (!e) return false;
  if (sys->thunks.count >= FBX_MAX_THUNKS) return false;
  RecordEntry(&sys->thunks, pc, e->name, e->trampoline);
  return true;
}

void FbxThunksRegisterFromElf(struct System *sys,
                              Elf64_Ehdr_ *ehdr,
                              size_t esize,
                              i64 aslr) {
  char *stab;
  i64 stablen;
  const Elf64_Sym_ *st;
  int n, i;
  const struct ThunkRegistryEntry *match;
  u64 value;
  u32 nameoff;
  EnsureTraceFlag();
  FbxThunksClear(sys);
  if (!(stab = GetElfStringTable(ehdr, esize))) return;
  if (!(st = GetElfSymbolTable(ehdr, esize, &n))) return;
  stablen = (uintptr_t)ehdr + esize - (uintptr_t)stab;
  for (i = 0; i < n && sys->thunks.count < FBX_MAX_THUNKS; ++i) {
    if (ELF64_ST_TYPE_(st[i].info) != STT_FUNC_) continue;
    nameoff = Read32(st[i].name);
    if (nameoff == 0 || (i64)nameoff >= stablen) continue;
    value = Read64(st[i].value);
    if (!value) continue;
    if (!(match = LookupRegistry(stab + nameoff))) continue;
    RecordEntry(&sys->thunks, value + (u64)aslr, match->name, match->trampoline);
    TraceLine("[thunk] registered", match->name, value + (u64)aslr);
  }
  if (g_thunk_trace) {
    char buf[80];
    int len = snprintf(buf, sizeof(buf),
                       "[thunk] scan done: %d entries registered\n",
                       sys->thunks.count);
    if (len > 0) (void)write(2, buf, (size_t)len);
  }
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 1.4 — machine-code fingerprinting for stripped binaries.             */
/*                                                                            */
/* The symbol-table path above succeeds only when the binary carries          */
/* .symtab or .dynstr/.dynsym.  Statically-linked binaries shipped stripped   */
/* (which is 100% of our high-cost bench corpus: Alpine's musl-static         */
/* busybox, jq, etc) carry neither.  We fall back to scanning each            */
/* PT_LOAD/PF_X program-header segment for byte-pattern matches against the  */
/* known prologues of well-recognised libc primitives.                       */
/*                                                                            */
/* Empirical discovery procedure (Phase 1.4 bring-up):                       */
/*   1. Build the canonical musl x86_64 hand-asm `memcpy.s` / `memset.s`     */
/*      via clang -target x86_64-linux-gnu -c.  The asm is hand-rolled with  */
/*      no register-allocator variation, so every byte of the prologue is    */
/*      stable across compiler versions.                                     */
/*   2. Compile musl's C `strlen.c` with -Os -fno-stack-protector.  The      */
/*      HASZERO word-loop produces a recognisable prologue:                  */
/*        movq %rdi, %rax ; testb $0x7, %dil ; jne <byte_loop> ; jmp <wloop> */
/*   3. For each candidate prologue, search the busybox `.text` segment via  */
/*      a python sliding-window scan; verify exactly one match (the          */
/*      function entry) and no false-positives anywhere else in the binary.  */
/*                                                                            */
/* Pattern stability notes:                                                   */
/*   - memcpy/memset: musl x86_64/{memcpy,memset}.s is hand-rolled and       */
/*     emits identical bytes for every Alpine build we sampled (Alpine 3.16  */
/*     through edge as of 2026-05).  Mask is all-0xFF (exact match).         */
/*   - strlen: gcc's HASZERO codegen IS stable across the gcc 11..14 range   */
/*     bundled with Alpine; if gcc 15 changes the loop shape we'd need to    */
/*     add a second fingerprint or widen the mask.                          */
/*                                                                            */
/* Function-boundary heuristic:                                              */
/*   For patterns >= 16 bytes long, the exact-match probability over random  */
/*   .text bytes is ~2^-128 (or much lower with the structured opcodes),    */
/*   so we trust pattern uniqueness alone — no boundary check required.    */
/*   For patterns < 16 bytes, we require the preceding byte to be a        */
/*   plausible inter-function pad/end:                                     */
/*     0xc3  (`ret`, end of prior function)                                  */
/*     0x90  (`nop` align padding)                                           */
/*     0xcc  (`int3` padding — debug builds)                                 */
/*     0xff  (final byte of `jmp/call` rel32 displacement — common immediately */
/*           preceding a tail-call target in libc)                          */
/*   This prevents short patterns from matching inside an unrelated         */
/*   instruction's immediate-byte stream, which would mis-register a thunk  */
/*   PC and crash on dispatch (the trampoline emulates `ret`, which expects */
/*   a real saved-PC on the guest stack).                                  */
/* ────────────────────────────────────────────────────────────────────────── */

#define FBX_FINGERPRINT_MAX_LEN 32

struct ThunkFingerprint;

/* Optional post-match disambiguation hook.
 *
 * Some pairs of musl primitives compile to identical wrapper prologues — the
 * canonical example is strcpy/strncpy (both compile to "push %r12; mov %rdi,
 * %r12; call __stp{n}cpy; mov %r12, %rax; pop %r12; ret").  We cannot tell
 * which is which from the prologue alone; the only discriminator is the
 * callee's prologue.
 *
 * `seg`/`seg_len`/`i` describe the match position (i is the offset within the
 * segment).  Implementations may follow the prologue's `call` displacement
 * forward and inspect callee bytes.  Return true to accept the match, false to
 * reject. */
typedef bool (*ThunkFingerprintVerifyFn)(const u8 *seg, size_t seg_len,
                                         size_t i);

struct ThunkFingerprint {
  const char *id;          /* diagnostic name, e.g. "memcpy_musl_x86_64" */
  const char *thunk_name;  /* registry key (must match kRegistry) */
  const u8 *pattern;       /* exact bytes to match (length = pattern_len) */
  const u8 *mask;          /* 0xFF = compare, 0x00 = wildcard */
  size_t pattern_len;
  /* Optional — NULL means "accept any prologue match". */
  ThunkFingerprintVerifyFn verify;
  /* If `verify` follows a `call rel32` displacement, this is the byte offset
   * within the matched pattern at which the `e8` opcode lives.  0 if unused.
   * Used by the shared CallTargetMatches helper. */
  size_t call_byte_offset;
};

/* musl x86_64 hand-asm memcpy — first 31 bytes through the `rep movsq` core.
 *
 *   48 89 f8                movq %rdi, %rax
 *   48 83 fa 08             cmpq $0x8, %rdx
 *   72 14                   jb   .+0x14
 *   f7 c7 07 00 00 00       testl $0x7, %edi
 *   74 0c                   je   .+0x0c
 *   a4                      movsb
 *   48 ff ca                decq %rdx
 *   f7 c7 07 00 00 00       testl $0x7, %edi
 *   75 f4                   jne  .-12
 *   48 89 d1                movq %rdx, %rcx
 *   48 c1 e9 03             shrq $0x3, %rcx
 *   f3 48 a5                rep movsq
 *
 * All bytes are stable across musl 1.2.x; no register-allocator variation. */
static const u8 kMemcpyMuslPattern[] = {
    0x48, 0x89, 0xf8,                    /* movq %rdi, %rax              */
    0x48, 0x83, 0xfa, 0x08,              /* cmpq $0x8, %rdx              */
    0x72, 0x14,                          /* jb   +0x14                   */
    0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00,  /* testl $0x7, %edi             */
    0x74, 0x0c,                          /* je   +0x0c                   */
    0xa4,                                /* movsb                        */
    0x48, 0xff, 0xca,                    /* decq %rdx                    */
    0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00,  /* testl $0x7, %edi             */
    0x75, 0xf4,                          /* jne  -12                     */
    0x48, 0x89, 0xd1,                    /* movq %rdx, %rcx              */
};
static const u8 kMemcpyMuslMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff,
};

/* musl x86_64 hand-asm memset — first 22 bytes through the multiply-by-ONES.
 *
 *   48 0f b6 c6                            movzbq %sil, %rax
 *   49 b8 01 01 01 01 01 01 01 01          movabsq $0x0101010101010101, %r8
 *   49 0f af c0                            imulq %r8, %rax
 *   48 83 fa 7e                            cmpq $0x7e, %rdx
 *
 * The 0x0101010101010101 immediate is the broadcast multiplier — distinctive
 * enough on its own; the imul + cmp lock it down.  All bytes stable. */
static const u8 kMemsetMuslPattern[] = {
    0x48, 0x0f, 0xb6, 0xc6,
    0x49, 0xb8, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x49, 0x0f, 0xaf, 0xc0,
    0x48, 0x83, 0xfa, 0x7e,
};
static const u8 kMemsetMuslMask[] = {
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
};

/* musl C strlen compiled with gcc -Os/-O2 — first 11 bytes through the
 * alignment branch.  The HASZERO word-loop later in the function uses the
 * 0x0101010101010101 + 0x8080808080808080 constants we'd traditionally
 * match, but those constants are written as `movabsq` IMMEDIATELY before
 * the loop body — meaning earlier code (memchr, strchrnul) hits the same
 * constants and we can't safely use them as the discriminator.  Instead
 * we match the prologue alignment-check sequence:
 *
 *   48 89 f8                movq %rdi, %rax
 *   40 f6 c7 07             testb $0x7, %dil
 *   75 0f                   jne  +0x0f       (byte_loop fallback)
 *   eb 1d                   jmp  +0x1d       (skip into word_loop)
 *
 * The `eb 1d` (short jmp) skip-distance varies between gcc versions; we
 * therefore mask the displacement byte (0x1d).  Verified against Alpine
 * musl-1.2.5 (busybox 1.36.x build): exactly one match in busybox. */
static const u8 kStrlenMuslPattern[] = {
    0x48, 0x89, 0xf8,        /* movq %rdi, %rax           */
    0x40, 0xf6, 0xc7, 0x07,  /* testb $0x7, %dil          */
    0x75, 0x0f,              /* jne   +0x0f               */
    0xeb, 0x1d,              /* jmp   +0x1d               */
};
static const u8 kStrlenMuslMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0x00,              /* mask the jmp displacement */
};

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 1.5 — fingerprint expansion for Phase-2 batch-2 primitives.          */
/*                                                                            */
/* memchr/strchr/strncmp/strcpy/strncpy.  Phase 2 batch-2 (#546) added the    */
/* trampolines + .symtab path for these; this set adds machine-code           */
/* fingerprints so stripped musl-static binaries (the dominant bench corpus   */
/* shape — Alpine's musl-static busybox / jq) benefit too.  See               */
/* work/tasks/549-elf-perf-phase-1.5-.../phase-1-report.md for the empirical  */
/* match table against                                                        */
/* Alpine's busybox 1.36.x build.                                             */
/*                                                                            */
/* All five primitives below are pure musl-C (no x86_64 hand-asm in           */
/* libc-top-half/musl/src/string/x86_64), so the bytes come from gcc -Os      */
/* compiling the published musl reference impl.  Discovery procedure mirrors  */
/* Phase 1.4: search the busybox `.text` segment for the function's own       */
/* characteristic constants/opcodes, then capture the prologue.               */
/*                                                                            */
/* IDENTICAL-PROLOGUE WRAPPERS:                                               */
/*   strcpy and strncpy compile to the same 16-byte wrapper (push r12; mov    */
/*   rdi, r12; call __stp{n}cpy; mov r12, rax; pop r12; ret) — the only      */
/*   discriminator is which function gets called.  We use a per-fingerprint   */
/*   `verify` callback that follows the `e8 rel32` displacement and inspects  */
/*   the callee's prologue: __stpcpy starts with "48 89 fa 48 89 f8 48 31 f2  */
/*   83 e2 07" (2-arg, no n-test), __stpncpy with "48 89 f8 41 54 49 89 fc   */
/*   48 31 f0 a8 07" (3-arg, tests n early via test $0x7, %al).               */
/* ────────────────────────────────────────────────────────────────────────── */

/* musl C memchr compiled with gcc -Os/-O2.  Prologue is the alignment-loop
 * entry:
 *
 *   40 0f b6 f6              movzbl %sil, %esi          (c = (uchar)c)
 *   40 f6 c7 07              testb $0x7, %dil           (s & ALIGN)
 *   75 1b                    jne   slow_byte_loop
 *   eb 24                    jmp   word_loop_entry
 *   0f 1f 40 00              4-byte NOP                 (next-function pad)
 *
 * The two short-jmp displacements (0x1b, 0x24) vary slightly between musl
 * versions and gcc versions — we mask both displacement bytes.  Verified
 * against Alpine's musl-1.2.5 busybox 1.36 build (exactly one match in
 * .text, at the function entry). */
static const u8 kMemchrMuslPattern[] = {
    0x40, 0x0f, 0xb6, 0xf6,        /* movzbl %sil, %esi     */
    0x40, 0xf6, 0xc7, 0x07,        /* testb $0x7, %dil      */
    0x75, 0x1b,                    /* jne   +0x1b           */
    0xeb, 0x24,                    /* jmp   +0x24           */
    0x0f, 0x1f, 0x40, 0x00,        /* 4-byte NOP            */
};
static const u8 kMemchrMuslMask[] = {
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0x00,                    /* mask jne displacement */
    0xff, 0x00,                    /* mask jmp displacement */
    0xff, 0xff, 0xff, 0xff,
};

/* musl C strchr wraps __strchrnul.  gcc -Os produces a distinctive tail
 * sequence — call result + cmovne against immediate zero:
 *
 *   53                       push   %rbx
 *   89 f3                    mov    %esi, %ebx           (save c)
 *   e8 .. .. .. ..           call   __strchrnul
 *   ba 00 00 00 00           mov    $0, %edx
 *   38 18                    cmp    %bl, (%rax)
 *   5b                       pop    %rbx
 *   48 0f 45 c2              cmovne %rdx, %rax           (clear rax on miss)
 *   c3                       ret
 *
 * Length 21 bytes including the masked 4-byte call displacement.  This is a
 * very specific tail — `ba 00 00 00 00 38 18 5b 48 0f 45 c2 c3` is essentially
 * unique to "strchr-after-strchrnul" across Alpine's full binary corpus. */
static const u8 kStrchrMuslPattern[] = {
    0x53,                          /* push %rbx                              */
    0x89, 0xf3,                    /* mov %esi, %ebx                         */
    0xe8, 0x00, 0x00, 0x00, 0x00,  /* call __strchrnul (masked)              */
    0xba, 0x00, 0x00, 0x00, 0x00,  /* mov $0, %edx                           */
    0x38, 0x18,                    /* cmp %bl, (%rax)                        */
    0x5b,                          /* pop %rbx                               */
    0x48, 0x0f, 0x45, 0xc2,        /* cmovne %rdx, %rax                      */
    0xc3,                          /* ret                                    */
};
static const u8 kStrchrMuslMask[] = {
    0xff,
    0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x00,  /* mask call displacement                 */
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff,
};

/* musl C strncmp compiled with gcc -Os.  Has a distinctive register choreography
 * around the n-- decrement and the dual byte loads:
 *
 *   31 c0                    xor   %eax, %eax            (eax = 0 default)
 *   48 85 d2                 test  %rdx, %rdx            (n == 0?)
 *   74 ..                    je    end_zero
 *   0f b6 0f                 movzbl (%rdi), %ecx         (load *l)
 *   44 0f b6 06              movzbl (%rsi), %r8d         (load *r)
 *   84 c9                    test  %cl, %cl              (*l == 0?)
 *   74 ..                    je    end
 *   48 83 ea 01              sub   $1, %rdx              (n--)
 *   49 89 d1                 mov   %rdx, %r9             (save n)
 *   0f 95 c2                 setne %dl                   (dl = (n != 0))
 *
 * Length 28 bytes.  The two short-jump displacements (0x5c, 0x56) vary across
 * musl/gcc versions — we mask them.  Highly specific: `setne %dl` directly
 * after a `sub`/`mov` triplet is uncommon outside this kind of "two-things-
 * still-valid" loop guard. */
static const u8 kStrncmpMuslPattern[] = {
    0x31, 0xc0,                    /* xor %eax, %eax                          */
    0x48, 0x85, 0xd2,              /* test %rdx, %rdx                         */
    0x74, 0x5c,                    /* je end_zero                             */
    0x0f, 0xb6, 0x0f,              /* movzbl (%rdi), %ecx                     */
    0x44, 0x0f, 0xb6, 0x06,        /* movzbl (%rsi), %r8d                     */
    0x84, 0xc9,                    /* test %cl, %cl                           */
    0x74, 0x56,                    /* je end                                  */
    0x48, 0x83, 0xea, 0x01,        /* sub $1, %rdx                            */
    0x49, 0x89, 0xd1,              /* mov %rdx, %r9                           */
    0x0f, 0x95, 0xc2,              /* setne %dl                               */
};
static const u8 kStrncmpMuslMask[] = {
    0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0x00,                    /* mask je displacement                    */
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0x00,                    /* mask je displacement                    */
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
};

/* musl strcpy compiles to a 16-byte trampoline that just calls __stpcpy and
 * returns the original dst pointer.  IDENTICAL bytes to the strncpy wrapper —
 * disambiguated by following the call to inspect the callee.  See the
 * VerifyStrcpy / VerifyStrncpy callbacks below.
 *
 *   41 54                    push %r12
 *   49 89 fc                 mov  %rdi, %r12
 *   e8 .. .. .. ..           call __stpcpy        (or __stpncpy for strncpy)
 *   4c 89 e0                 mov  %r12, %rax
 *   41 5c                    pop  %r12
 *   c3                       ret
 *
 * Length 16 bytes.  Highly specific.  */
static const u8 kStrcpyMuslPattern[] = {
    0x41, 0x54,                    /* push %r12                               */
    0x49, 0x89, 0xfc,              /* mov %rdi, %r12                          */
    0xe8, 0x00, 0x00, 0x00, 0x00,  /* call __stp(n)cpy (masked)               */
    0x4c, 0x89, 0xe0,              /* mov %r12, %rax                          */
    0x41, 0x5c,                    /* pop %r12                                */
    0xc3,                          /* ret                                     */
};
static const u8 kStrcpyMuslMask[] = {
    0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x00,  /* mask 4-byte call displacement           */
    0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff,
};

/* strncpy uses the SAME pattern as strcpy — see comment above.  Stored as a
 * separate fingerprint so the verifier callback can route to the strncpy
 * trampoline.  We share the underlying pattern/mask arrays. */
#define kStrncpyMuslPattern kStrcpyMuslPattern
#define kStrncpyMuslMask    kStrcpyMuslMask

/* Bounds-checked little-endian 32-bit signed read at byte offset `off`. */
static bool ReadRel32(const u8 *seg, size_t seg_len, size_t off, int32_t *out) {
  if (off + 4 > seg_len) return false;
  *out = (int32_t)((u32)seg[off] | ((u32)seg[off + 1] << 8) |
                   ((u32)seg[off + 2] << 16) | ((u32)seg[off + 3] << 24));
  return true;
}

/* Bounds-checked match: returns true iff seg[at..at+pat_len) equals `pat`
 * (under `mask`). */
static bool MatchAt(const u8 *seg, size_t seg_len, size_t at, const u8 *pat,
                    const u8 *mask, size_t pat_len) {
  size_t k;
  if (at + pat_len > seg_len) return false;
  for (k = 0; k < pat_len; ++k) {
    if ((seg[at + k] & mask[k]) != (pat[k] & mask[k])) return false;
  }
  return true;
}

/* __stpcpy prologue — gcc -Os emission of musl's stpcpy.c:
 *
 *   48 89 fa                 mov %rdi, %rdx       (save dst)
 *   48 89 f8                 mov %rdi, %rax       (return-value tracker)
 *   48 31 f2                 xor %rsi, %rdx       (low bits = src ^ dst)
 *   83 e2 07                 and $0x7, %edx       (test ALIGN equality)
 *
 * 12 bytes, no register variation, no early `test rdx, rdx` (2-arg function). */
static const u8 kStpcpyPrologue[] = {
    0x48, 0x89, 0xfa,
    0x48, 0x89, 0xf8,
    0x48, 0x31, 0xf2,
    0x83, 0xe2, 0x07,
};
static const u8 kStpcpyPrologueMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
};

/* __stpncpy prologue — gcc -Os emission of musl's stpncpy.c:
 *
 *   48 89 f8                 mov %rdi, %rax       (return-value tracker)
 *   41 54                    push %r12            (3-arg: callee-saved use)
 *   49 89 fc                 mov %rdi, %r12       (save dst)
 *   48 31 f0                 xor %rsi, %rax       (low bits = src ^ dst)
 *   a8 07                    test $0x7, %al       (ALIGN equality test)
 *
 * 13 bytes.  The early `push %r12` is the discriminator — __stpcpy doesn't
 * touch %r12, but __stpncpy needs it (3-arg version saves dst across the
 * pad-with-zero call to memset at the end). */
static const u8 kStpncpyPrologue[] = {
    0x48, 0x89, 0xf8,
    0x41, 0x54,
    0x49, 0x89, 0xfc,
    0x48, 0x31, 0xf0,
    0xa8, 0x07,
};
static const u8 kStpncpyPrologueMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff,
};

/* Shared callee-following helper.  `i` is the strcpy/strncpy prologue offset
 * within `seg`.  The call opcode lives at seg[i + 5]; the rel32 immediate at
 * seg[i + 6..i + 10].  Returns true iff the callee at the computed offset
 * matches `expected_prologue`. */
static bool CalleePrologueMatches(const u8 *seg, size_t seg_len, size_t i,
                                  const u8 *prologue, const u8 *mask,
                                  size_t prologue_len) {
  int32_t disp;
  size_t call_end;
  intptr_t target;
  if (!ReadRel32(seg, seg_len, i + 6, &disp)) return false;
  call_end = i + 10;  /* byte AFTER the rel32 immediate                       */
  /* Compute target = call_end + disp, defending against signed overflow into
   * negative seg-offsets (which can happen for legitimately-short backward
   * jumps to libc functions earlier in the segment). */
  if (disp < 0) {
    /* Backward — call_end + disp must remain >= 0 and within seg. */
    if ((intptr_t)call_end + disp < 0) return false;
    target = (intptr_t)call_end + disp;
  } else {
    if (call_end > seg_len - (size_t)disp) return false;
    target = (intptr_t)call_end + disp;
  }
  if ((size_t)target >= seg_len) return false;
  return MatchAt(seg, seg_len, (size_t)target, prologue, mask, prologue_len);
}

static bool VerifyStrcpy(const u8 *seg, size_t seg_len, size_t i) {
  return CalleePrologueMatches(seg, seg_len, i, kStpcpyPrologue,
                               kStpcpyPrologueMask, sizeof(kStpcpyPrologue));
}

static bool VerifyStrncpy(const u8 *seg, size_t seg_len, size_t i) {
  return CalleePrologueMatches(seg, seg_len, i, kStpncpyPrologue,
                               kStpncpyPrologueMask, sizeof(kStpncpyPrologue));
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 2 batch-3 — fingerprint expansion for batch-3 primitives.            */
/*                                                                            */
/* strnlen / strcasecmp / strncasecmp / strstr / memmove.  Phase 2 batch-3    */
/* (firebox-elf-v2-phase2-batch-3-thunks) adds the trampolines + .symtab path;*/
/* this set adds machine-code fingerprints so stripped musl-static binaries   */
/* (Alpine's busybox / jq, the dominant bench-corpus shape) benefit too.      */
/*                                                                            */
/* Pattern-discovery procedure (mirrors Phase 1.5):                           */
/*   1. Locate the function in the bench-corpus busybox via the call graph:   */
/*      strnlen lives next to its memchr-tail-call site; strcasecmp / strncase*/
/*      cmp live alongside their inlined tolower at 0x4d60cc; memmove lives   */
/*      directly above memcpy (musl hand-asm collocates them in arch/x86_64); */
/*      strstr lives at its caller of strchr.                                 */
/*   2. Capture the prologue bytes from `objdump -d -M intel`.                */
/*   3. Verify exactly one match in the segment and no false positives via    */
/*      the in-repo /tmp/fp-scan/scan.py harness.                              */
/*                                                                            */
/* All 5 patterns matched exactly once in the bench-corpus busybox            */
/* (Alpine 1.36 / musl 1.2.x) with zero false positives at fingerprint        */
/* commit time.  See work/tasks/555-elf-perf-phase-2-batch-3-thunks-...       */
/* /phase-1-report.md for the empirical match table.                          */
/* ────────────────────────────────────────────────────────────────────────── */

/* musl C strnlen — calls memchr internally.  Distinctive 31-byte prologue
 * captures the full body up through the cmovne after the memchr call.  The
 * memchr call displacement is masked (target depends on memchr's location in
 * the binary).
 *
 *   55                       push   %rbp
 *   48 89 f2                 mov    %rsi, %rdx    (n → 3rd arg of memchr)
 *   48 89 fd                 mov    %rdi, %rbp    (save s)
 *   53                       push   %rbx
 *   48 89 f3                 mov    %rsi, %rbx    (save n for fallback ret)
 *   31 f6                    xor    %esi, %esi    (c = 0 → 2nd arg of memchr)
 *   48 83 ec 08              sub    $0x8, %rsp
 *   e8 .. .. .. ..           call   memchr
 *   48 89 c6                 mov    %rax, %rsi
 *   48 29 ee                 sub    %rbp, %rsi    (rsi = p - s)
 *   48 85 c0                 test   %rax, %rax    (p ? : n)
 */
static const u8 kStrnlenMuslPattern[] = {
    0x55,                          /* push %rbp                                */
    0x48, 0x89, 0xf2,              /* mov %rsi, %rdx                           */
    0x48, 0x89, 0xfd,              /* mov %rdi, %rbp                           */
    0x53,                          /* push %rbx                                */
    0x48, 0x89, 0xf3,              /* mov %rsi, %rbx                           */
    0x31, 0xf6,                    /* xor %esi, %esi                           */
    0x48, 0x83, 0xec, 0x08,        /* sub $0x8, %rsp                           */
    0xe8, 0x00, 0x00, 0x00, 0x00,  /* call memchr (masked rel32)               */
    0x48, 0x89, 0xc6,              /* mov %rax, %rsi                           */
    0x48, 0x29, 0xee,              /* sub %rbp, %rsi                           */
    0x48, 0x85, 0xc0,              /* test %rax, %rax                          */
};
static const u8 kStrnlenMuslMask[] = {
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x00,  /* mask call displacement                   */
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
};

/* musl C strcasecmp — 2-arg loop calling inline ASCII tolower (single byte
 * load + test + jne / jmp idiom).  20-byte prologue captures: push frame, save
 * args, dereference *l, test for NUL, conditional jump into loop body OR jmp
 * to the post-loop final-tolower path.  Both short-jump displacements are
 * masked to defend against version drift.
 *
 *   41 54                    push   %r12
 *   55                       push   %rbp
 *   48 89 fd                 mov    %rdi, %rbp    (save *l)
 *   53                       push   %rbx
 *   0f b6 3f                 movzbl (%rdi), %edi  (load *l)
 *   48 89 f3                 mov    %rsi, %rbx    (save *r)
 *   40 84 ff                 test   %dil, %dil    (*l == 0?)
 *   75 ??                    jne    +loop_body
 *   eb ??                    jmp    +exit_path
 */
static const u8 kStrcasecmpMuslPattern[] = {
    0x41, 0x54,                    /* push %r12                                */
    0x55,                          /* push %rbp                                */
    0x48, 0x89, 0xfd,              /* mov %rdi, %rbp                           */
    0x53,                          /* push %rbx                                */
    0x0f, 0xb6, 0x3f,              /* movzbl (%rdi), %edi                      */
    0x48, 0x89, 0xf3,              /* mov %rsi, %rbx                           */
    0x40, 0x84, 0xff,              /* test %dil, %dil                          */
    0x75, 0x00,                    /* jne +loop                                */
    0xeb, 0x00,                    /* jmp +exit                                */
};
static const u8 kStrcasecmpMuslMask[] = {
    0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0x00,                    /* mask jne displacement                    */
    0xff, 0x00,                    /* mask jmp displacement                    */
};

/* musl C strncasecmp — 3-arg variant.  Distinguished from strcasecmp by the
 * early `test %rdx, %rdx ; je end_zero` block that handles the n==0 case
 * BEFORE the register saves (musl's `if (!n--) return 0;`).  22-byte prologue:
 *
 *   48 85 d2                 test   %rdx, %rdx    (n == 0?)
 *   0f 84 ?? ?? 00 00        je     end_zero      (full 4-byte rel32)
 *   41 55                    push   %r13
 *   41 54                    push   %r12
 *   55                       push   %rbp
 *   48 89 fd                 mov    %rdi, %rbp    (save *l)
 *   53                       push   %rbx
 *   48 83 ec 08              sub    $0x8, %rsp
 *
 * The je rel32 displacement varies by function size — mask the low two bytes
 * (high two are 0x00 0x00 for any forward jump within ~64 KiB, which strn-
 * casecmp comfortably is).  ALL FIVE register pushes are 13 bytes; the early
 * je is what discriminates from strcasecmp.
 */
static const u8 kStrncasecmpMuslPattern[] = {
    0x48, 0x85, 0xd2,              /* test %rdx, %rdx                          */
    0x0f, 0x84, 0x00, 0x00, 0x00, 0x00,  /* je end_zero (masked)               */
    0x41, 0x55,                    /* push %r13                                */
    0x41, 0x54,                    /* push %r12                                */
    0x55,                          /* push %rbp                                */
    0x48, 0x89, 0xfd,              /* mov %rdi, %rbp                           */
    0x53,                          /* push %rbx                                */
    0x48, 0x83, 0xec, 0x08,        /* sub $0x8, %rsp                           */
};
static const u8 kStrncasecmpMuslMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0x00, 0x00, 0xff, 0xff,  /* mask low two displacement bytes    */
    0xff, 0xff,
    0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff, 0xff,
};

/* musl x86_64 hand-asm memmove — immediately above memcpy in
 * arch/x86_64/memmove.s.  32-byte prologue covers the overlap check and the
 * full reverse-copy core.  The `jae <memcpy>` rel32 displacement (4 bytes
 * starting at offset 11) is masked because its target depends on memcpy's
 * placement in the binary.
 *
 *   48 89 f8                 mov    %rdi, %rax    (return-value tracker)
 *   48 29 f0                 sub    %rsi, %rax    (rax = dst - src)
 *   48 39 d0                 cmp    %rdx, %rax    (rax >= n? → forward safe)
 *   0f 83 ?? ?? ?? ??        jae    <memcpy>      (masked rel32)
 *   48 89 d1                 mov    %rdx, %rcx
 *   48 8d 7c 17 ff           lea    -1(%rdi,%rdx,1), %rdi   (point at last byte)
 *   48 8d 74 16 ff           lea    -1(%rsi,%rdx,1), %rsi
 *   fd                       std
 *   f3 a4                    rep movsb
 *   fc                       cld
 *
 * `std`/`rep movsb`/`cld` together are extremely distinctive: musl is the
 * only common libc that emits `std`-then-`rep movsb` in this exact shape. */
static const u8 kMemmoveMuslPattern[] = {
    0x48, 0x89, 0xf8,              /* mov %rdi, %rax                           */
    0x48, 0x29, 0xf0,              /* sub %rsi, %rax                           */
    0x48, 0x39, 0xd0,              /* cmp %rdx, %rax                           */
    0x0f, 0x83, 0x00, 0x00, 0x00, 0x00,  /* jae memcpy (masked rel32)          */
    0x48, 0x89, 0xd1,              /* mov %rdx, %rcx                           */
    0x48, 0x8d, 0x7c, 0x17, 0xff,  /* lea -1(%rdi,%rdx), %rdi                  */
    0x48, 0x8d, 0x74, 0x16, 0xff,  /* lea -1(%rsi,%rdx), %rsi                  */
    0xfd,                          /* std                                      */
    0xf3, 0xa4,                    /* rep movsb                                */
    0xfc,                          /* cld                                      */
};
static const u8 kMemmoveMuslMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0x00, 0x00, 0x00, 0x00,  /* mask jae displacement              */
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff,
    0xff,
};

/* musl C strstr — prologue tests `n[0] == 0` first via `movsx (%rsi), %esi`;
 * if true, the function returns the haystack pointer immediately.  17-byte
 * prologue is below the 16-byte specificity threshold by ONE byte but the
 * `movsx` byte-load + early-ret idiom is extremely uncommon outside musl's
 * strstr — verified zero false positives in the bench-corpus busybox.
 *
 *   55                       push   %rbp
 *   48 89 f5                 mov    %rsi, %rbp    (save needle)
 *   0f be 36                 movsx  (%rsi), %esi  (n[0], signed)
 *   48 89 f8                 mov    %rdi, %rax    (default return value)
 *   40 84 f6                 test   %sil, %sil    (n[0] == 0?)
 *   75 09                    jne    +9            (skip early-return path)
 *   5d                       pop    %rbp
 *   c3                       ret
 *
 * The jne displacement (0x09) is the byte-offset to the call-to-strchr that
 * begins the search body.  We mask it to defend against codegen drift. */
static const u8 kStrstrMuslPattern[] = {
    0x55,                          /* push %rbp                                */
    0x48, 0x89, 0xf5,              /* mov %rsi, %rbp                           */
    0x0f, 0xbe, 0x36,              /* movsx (%rsi), %esi                       */
    0x48, 0x89, 0xf8,              /* mov %rdi, %rax                           */
    0x40, 0x84, 0xf6,              /* test %sil, %sil                          */
    0x75, 0x00,                    /* jne +call-to-strchr (masked)             */
    0x5d,                          /* pop %rbp                                 */
    0xc3,                          /* ret                                      */
};
static const u8 kStrstrMuslMask[] = {
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0x00,                    /* mask jne displacement                    */
    0xff,
    0xff,
};

/* ────────────────────────────────────────────────────────────────────────── */
/* Phase 1 EXHAUSTIVE SWEEP — #564 (firebox-elf-v2-phase2-batch-4-thunks)     */
/*                                                                            */
/* Batch-4 fingerprints close the remaining bounded CPU-hot libc surface:     */
/*   - memrchr / strrchr        (backward / last-occurrence scans)            */
/*   - strspn / strcspn / strpbrk (byte-set bitmap scans)                     */
/*   - strtok_r                  (reentrant tokenizer)                        */
/*   - strcmp                    (forward-walk byte compare; #559 expansion)  */
/*                                                                            */
/* Discovery — same procedure as Phase 1.5 / batch-3:                         */
/*   1. Disassemble the bench-corpus busybox (`llvm-objdump -d -M intel`).    */
/*   2. Locate each function by call-graph relationship to a Phase-1/1.5/     */
/*      batch-3 anchor (memchr 0x4003c0, strlen 0x4009f0, strnlen 0x400bf0,   */
/*      strncasecmp 0x400a70, memrchr 0x4004d0 once found).                   */
/*   3. Capture the prologue bytes; mask call/jump displacements that vary    */
/*      with the callee's binary placement.                                   */
/*   4. Verify exactly one match in the bench-fixture `.text` segment with    */
/*      zero false positives.                                                 */
/*                                                                            */
/* Per-prologue identification (Alpine 1.36 / musl 1.2.x):                    */
/*   memrchr      @ 0x4004d0 — `lea rax, [rdi+rdx-1]` opens backward walker   */
/*   strrchr      @ 0x400c40 — `push r12; mov r12d, esi; ...; call strlen;    */
/*                              ... ; jmp memrchr` (tail-call)                */
/*   strcspn      @ 0x4008e0 — `push rbp; mov rbp, rdi; push rbx; sub rsp,    */
/*                              0x28; movsx esi,(rsi); ...` (stack bitmap)   */
/*   strspn       @ 0x400d10 — `movzx ecx,(rsi); pxor xmm0; xor eax; movaps   */
/*                              [rsp-0x28], xmm0; movaps [rsp-0x18], xmm0`   */
/*                              (red-zone bitmap; doesn't push frame)         */
/*   strpbrk      @ 0x400c20 — `push rbx; mov rbx, rdi; call strcspn; mov     */
/*                              edx, 0; add rax, rbx; pop rbx; cmp (rax),0;   */
/*                              cmove rax, rdx` (strcspn wrapper)             */
/*   strtok_r     @ 0x4012b0 — `push r13; mov r13, rdx; push r12; mov r12,    */
/*                              rdi; push rbp; mov rbp, rsi; test rdi, rdi;   */
/*                              je end_init; mov rdi, r12`                    */
/*   strcmp       @ 0x400890 — `movzx edx,(rdi); movzx ecx,(rsi); mov eax,1;  */
/*                              cmp cl,dl; je +1a; jmp +27` (#559 expansion;  */
/*                              the gcc -Os emission for this build is        */
/*                              stable; if a future build mangles the         */
/*                              register allocator the .symtab path covers).  */
/*                                                                            */
/* All fingerprints clear the 16-byte intrinsic-specificity threshold except  */
/* strcmp at 14 bytes — the function-boundary heuristic in ScanSegment        */
/* protects it against accidental matches inside unrelated instruction        */
/* streams.                                                                   */
/* ────────────────────────────────────────────────────────────────────────── */

/* musl memrchr — 32-byte prologue covering the backward-walk setup + the
 * first loop iteration head.  All bytes stable; no register variation; no
 * displacement masking required (the `jmp +0x10` displacement is intra-
 * prologue and the embedded `nop` filler is part of the canonical body).
 *
 *   48 8d 44 17 ff          lea    rax, [rdi + rdx - 1]   (end-of-buffer)
 *   40 0f b6 f6             movzx  esi, sil               (c = (uchar)c)
 *   48 83 ef 01             sub    rdi, 1                 (s_lo = s - 1)
 *   eb 10                   jmp    +0x10                  (enter loop tail)
 *   90                      nop                           (alignment)
 *   49 89 c0                mov    r8, rax                (loop body start)
 *   48 83 e8 01             sub    rax, 1
 *   41 0f b6 10             movzx  edx, byte ptr [r8]
 *   39 f2                   cmp    edx, esi
 *   74 08                   je     +0x08                  (hit → return r8)
 *   48                      (REX prefix of cmp rax, rdi follow-on)
 */
static const u8 kMemrchrMuslPattern[] = {
    0x48, 0x8d, 0x44, 0x17, 0xff,  /* lea rax, [rdi+rdx-1]                     */
    0x40, 0x0f, 0xb6, 0xf6,        /* movzx esi, sil                           */
    0x48, 0x83, 0xef, 0x01,        /* sub rdi, 1                               */
    0xeb, 0x10,                    /* jmp +0x10                                */
    0x90,                          /* nop                                      */
    0x49, 0x89, 0xc0,              /* mov r8, rax                              */
    0x48, 0x83, 0xe8, 0x01,        /* sub rax, 1                               */
    0x41, 0x0f, 0xb6, 0x10,        /* movzx edx, byte ptr [r8]                 */
    0x39, 0xf2,                    /* cmp edx, esi                             */
    0x74, 0x08,                    /* je +0x08                                 */
};
static const u8 kMemrchrMuslMask[] = {
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff,
};

/* musl strrchr — gcc -Os wrapper calling strlen then tail-jumping memrchr.
 * 22-byte prologue captures setup + the call-to-strlen + the post-call
 * length-adjust.  The 4-byte call displacement is masked.
 *
 *   41 54                   push   r12
 *   41 89 f4                mov    r12d, esi              (save c)
 *   55                      push   rbp
 *   48 89 fd                mov    rbp, rdi               (save s)
 *   48 83 ec 08             sub    rsp, 8
 *   e8 ?? ?? ?? ??          call   strlen                 (masked rel32)
 *   48 83 c4 08             add    rsp, 8
 */
static const u8 kStrrchrMuslPattern[] = {
    0x41, 0x54,                    /* push r12                                 */
    0x41, 0x89, 0xf4,              /* mov r12d, esi                            */
    0x55,                          /* push rbp                                 */
    0x48, 0x89, 0xfd,              /* mov rbp, rdi                             */
    0x48, 0x83, 0xec, 0x08,        /* sub rsp, 8                               */
    0xe8, 0x00, 0x00, 0x00, 0x00,  /* call strlen (masked)                     */
    0x48, 0x83, 0xc4, 0x08,        /* add rsp, 8                               */
};
static const u8 kStrrchrMuslMask[] = {
    0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x00,  /* mask call displacement                   */
    0xff, 0xff, 0xff, 0xff,
};

/* musl strcspn — 24-byte prologue captures frame setup + the short-circuit
 * single-char check (`*set == NUL` returns 0; `set[1] == NUL` would also
 * short-circuit, falling through to a strchrnul call).
 *
 *   55                      push   rbp
 *   48 89 fd                mov    rbp, rdi               (save s)
 *   53                      push   rbx
 *   48 89 f3                mov    rbx, rsi               (save set)
 *   48 83 ec 28             sub    rsp, 0x28              (32B bitmap + slack)
 *   0f be 36                movsx  esi, byte ptr [rsi]    (load set[0])
 *   40 84 f6                test   sil, sil               (set[0] == 0?)
 *   74 06                   je     +6                     (yes → return 0)
 *   80 7b 01 00             cmp    byte ptr [rbx+1], 0    (set[1] == 0?)
 */
static const u8 kStrcspnMuslPattern[] = {
    0x55,                          /* push rbp                                 */
    0x48, 0x89, 0xfd,              /* mov rbp, rdi                             */
    0x53,                          /* push rbx                                 */
    0x48, 0x89, 0xf3,              /* mov rbx, rsi                             */
    0x48, 0x83, 0xec, 0x28,        /* sub rsp, 0x28                            */
    0x0f, 0xbe, 0x36,              /* movsx esi, byte ptr [rsi]                */
    0x40, 0x84, 0xf6,              /* test sil, sil                            */
    0x74, 0x06,                    /* je +6                                    */
    0x80, 0x7b, 0x01, 0x00,        /* cmp byte ptr [rbx+1], 0                  */
};
static const u8 kStrcspnMuslMask[] = {
    0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
};

/* musl strspn — gcc -Os emits the frame-less variant (red-zone bitmap; no
 * push rbp; xmm0 zeroes the bitmap area at [rsp-0x28]).  24-byte prologue.
 *
 *   0f b6 0e                movzx  ecx, byte ptr [rsi]    (load set[0])
 *   66 0f ef c0             pxor   xmm0, xmm0
 *   31 c0                   xor    eax, eax               (count = 0)
 *   0f 29 44 24 d8          movaps xmmword ptr [rsp-0x28], xmm0
 *   0f 29 44 24 e8          movaps xmmword ptr [rsp-0x18], xmm0
 *   84 c9                   test   cl, cl                 (set[0] == 0?)
 *   74 ??                   je     end                    (masked disp)
 *   80 7e 01 00             cmp    byte ptr [rsi+1], 0
 */
static const u8 kStrspnMuslPattern[] = {
    0x0f, 0xb6, 0x0e,              /* movzx ecx, byte ptr [rsi]                */
    0x66, 0x0f, 0xef, 0xc0,        /* pxor xmm0, xmm0                          */
    0x31, 0xc0,                    /* xor eax, eax                             */
    0x0f, 0x29, 0x44, 0x24, 0xd8,  /* movaps [rsp-0x28], xmm0                  */
    0x0f, 0x29, 0x44, 0x24, 0xe8,  /* movaps [rsp-0x18], xmm0                  */
    0x84, 0xc9,                    /* test cl, cl                              */
    0x74, 0x00,                    /* je end (masked)                          */
    0x80, 0x7e, 0x01, 0x00,        /* cmp byte ptr [rsi+1], 0                  */
};
static const u8 kStrspnMuslMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0x00,                    /* mask je displacement                     */
    0xff, 0xff, 0xff, 0xff,
};

/* musl strpbrk — gcc -Os wrapper around strcspn.  24-byte prologue captures
 * frame setup + the call + the cmove-on-NUL idiom.
 *
 *   53                      push   rbx
 *   48 89 fb                mov    rbx, rdi               (save s)
 *   e8 ?? ?? ?? ??          call   strcspn                (masked rel32)
 *   ba 00 00 00 00          mov    edx, 0                 (NULL on miss)
 *   48 01 d8                add    rax, rbx               (p = s + strcspn)
 *   5b                      pop    rbx
 *   80 38 00                cmp    byte ptr [rax], 0      (*p == 0?)
 *   48 0f 44 c2             cmove  rax, rdx               (yes → NULL)
 */
static const u8 kStrpbrkMuslPattern[] = {
    0x53,                          /* push rbx                                 */
    0x48, 0x89, 0xfb,              /* mov rbx, rdi                             */
    0xe8, 0x00, 0x00, 0x00, 0x00,  /* call strcspn (masked)                    */
    0xba, 0x00, 0x00, 0x00, 0x00,  /* mov edx, 0                               */
    0x48, 0x01, 0xd8,              /* add rax, rbx                             */
    0x5b,                          /* pop rbx                                  */
    0x80, 0x38, 0x00,              /* cmp byte ptr [rax], 0                    */
    0x48, 0x0f, 0x44, 0xc2,        /* cmove rax, rdx                           */
};
static const u8 kStrpbrkMuslMask[] = {
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x00,  /* mask call displacement                   */
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
};

/* musl strtok_r — gcc -Os 3-arg variant.  22-byte prologue covers the three
 * callee-saved register pushes (r13/r12/rbp), the arg-save shuffles, the
 * `s == NULL` test, and the entry into the post-init body that prepares the
 * strspn call.  The `je +0x55` displacement points into the resume-from-
 * state branch; mask it for codegen drift.
 *
 *   41 55                   push   r13
 *   49 89 d5                mov    r13, rdx               (save &state)
 *   41 54                   push   r12
 *   49 89 fc                mov    r12, rdi               (save s)
 *   55                      push   rbp
 *   48 89 f5                mov    rbp, rsi               (save sep)
 *   48 85 ff                test   rdi, rdi               (s == NULL?)
 *   74 ??                   je     resume                 (masked disp)
 *   4c 89 e7                mov    rdi, r12               (else: arm strspn)
 */
static const u8 kStrtokRMuslPattern[] = {
    0x41, 0x55,                    /* push r13                                 */
    0x49, 0x89, 0xd5,              /* mov r13, rdx                             */
    0x41, 0x54,                    /* push r12                                 */
    0x49, 0x89, 0xfc,              /* mov r12, rdi                             */
    0x55,                          /* push rbp                                 */
    0x48, 0x89, 0xf5,              /* mov rbp, rsi                             */
    0x48, 0x85, 0xff,              /* test rdi, rdi                            */
    0x74, 0x00,                    /* je resume (masked)                       */
    0x4c, 0x89, 0xe7,              /* mov rdi, r12                             */
};
static const u8 kStrtokRMuslMask[] = {
    0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0x00,                    /* mask je displacement                     */
    0xff, 0xff, 0xff,
};

/* musl strcmp — #559 fingerprint.  gcc -Os emits a leading byte-compare with
 * eax pre-loaded to 1 (the "non-equal" sentinel) — characteristic of the
 * if-first-byte-differs early-return path.  17-byte prologue (within the
 * intrinsic-specificity threshold of 16 by ONE byte; the `b8 01 00 00 00`
 * immediate-1 + `38 d1` cmp-of-tolerated-bytes idiom is uncommon outside
 * this exact strcmp shape).
 *
 *   0f b6 17                movzx  edx, byte ptr [rdi]    (*a)
 *   0f b6 0e                movzx  ecx, byte ptr [rsi]    (*b)
 *   b8 01 00 00 00          mov    eax, 1                 (sentinel)
 *   38 d1                   cmp    cl, dl                 (eq?)
 *   74 1a                   je     loop                   (masked disp)
 *   eb 27                   jmp    diff                   (masked disp)
 *
 * NOTE: per the existing thunks.h note, memcmp/strcmp historically deferred
 * because gcc emits per-build register-allocator variations.  This bench-
 * fixture build's strcmp IS stable (verified at fingerprint time); when a
 * future build mangles the prologue the fingerprint silently misses and the
 * threaded-code dispatcher falls back to byte-by-byte interpretation —
 * graceful degradation.  The .symtab path (when present) catches non-musl
 * builds.
 */
static const u8 kStrcmpMuslPattern[] = {
    0x0f, 0xb6, 0x17,              /* movzx edx, byte ptr [rdi]                */
    0x0f, 0xb6, 0x0e,              /* movzx ecx, byte ptr [rsi]                */
    0xb8, 0x01, 0x00, 0x00, 0x00,  /* mov eax, 1                               */
    0x38, 0xd1,                    /* cmp cl, dl                               */
    0x74, 0x00,                    /* je loop (masked)                         */
    0xeb, 0x00,                    /* jmp diff (masked)                        */
};
static const u8 kStrcmpMuslMask[] = {
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
    0xff, 0x00,                    /* mask je displacement                     */
    0xff, 0x00,                    /* mask jmp displacement                    */
};

static const struct ThunkFingerprint kFingerprints[] = {
    {"memcpy_musl_x86_64", "memcpy",
     kMemcpyMuslPattern, kMemcpyMuslMask, sizeof(kMemcpyMuslPattern),
     NULL, 0},
    {"memset_musl_x86_64", "memset",
     kMemsetMuslPattern, kMemsetMuslMask, sizeof(kMemsetMuslPattern),
     NULL, 0},
    {"strlen_musl_x86_64", "strlen",
     kStrlenMuslPattern, kStrlenMuslMask, sizeof(kStrlenMuslPattern),
     NULL, 0},
    /* Phase 1.5 expansion (firebox-elf-v2-phase1.5-fingerprint-expansion-batch-2). */
    {"memchr_musl_x86_64", "memchr",
     kMemchrMuslPattern, kMemchrMuslMask, sizeof(kMemchrMuslPattern),
     NULL, 0},
    {"strchr_musl_x86_64", "strchr",
     kStrchrMuslPattern, kStrchrMuslMask, sizeof(kStrchrMuslPattern),
     NULL, 0},
    {"strncmp_musl_x86_64", "strncmp",
     kStrncmpMuslPattern, kStrncmpMuslMask, sizeof(kStrncmpMuslPattern),
     NULL, 0},
    /* strcpy + strncpy share an identical 16-byte prologue and are
     * disambiguated ONLY by following the `call` displacement and
     * inspecting the callee's first ~13 bytes. */
    {"strcpy_musl_x86_64", "strcpy",
     kStrcpyMuslPattern, kStrcpyMuslMask, sizeof(kStrcpyMuslPattern),
     VerifyStrcpy, 5},
    {"strncpy_musl_x86_64", "strncpy",
     kStrncpyMuslPattern, kStrncpyMuslMask, sizeof(kStrncpyMuslPattern),
     VerifyStrncpy, 5},
    /* Phase 2 batch-3 (firebox-elf-v2-phase2-batch-3-thunks). */
    {"strnlen_musl_x86_64", "strnlen",
     kStrnlenMuslPattern, kStrnlenMuslMask, sizeof(kStrnlenMuslPattern),
     NULL, 0},
    {"strcasecmp_musl_x86_64", "strcasecmp",
     kStrcasecmpMuslPattern, kStrcasecmpMuslMask,
     sizeof(kStrcasecmpMuslPattern),
     NULL, 0},
    {"strncasecmp_musl_x86_64", "strncasecmp",
     kStrncasecmpMuslPattern, kStrncasecmpMuslMask,
     sizeof(kStrncasecmpMuslPattern),
     NULL, 0},
    {"memmove_musl_x86_64", "memmove",
     kMemmoveMuslPattern, kMemmoveMuslMask, sizeof(kMemmoveMuslPattern),
     NULL, 0},
    {"strstr_musl_x86_64", "strstr",
     kStrstrMuslPattern, kStrstrMuslMask, sizeof(kStrstrMuslPattern),
     NULL, 0},
    /* Phase 1 EXHAUSTIVE SWEEP — #564 (firebox-elf-v2-phase2-batch-4-thunks).
     * Batch-4: memrchr / strrchr / strspn / strcspn / strpbrk / strtok_r +
     * strcmp.  strdup / strndup / memcmp / strtok deliberately skipped —
     * see thunks.c header comment above the batch-4 trampoline block. */
    {"memrchr_musl_x86_64", "memrchr",
     kMemrchrMuslPattern, kMemrchrMuslMask, sizeof(kMemrchrMuslPattern),
     NULL, 0},
    {"strrchr_musl_x86_64", "strrchr",
     kStrrchrMuslPattern, kStrrchrMuslMask, sizeof(kStrrchrMuslPattern),
     NULL, 0},
    {"strcspn_musl_x86_64", "strcspn",
     kStrcspnMuslPattern, kStrcspnMuslMask, sizeof(kStrcspnMuslPattern),
     NULL, 0},
    {"strspn_musl_x86_64", "strspn",
     kStrspnMuslPattern, kStrspnMuslMask, sizeof(kStrspnMuslPattern),
     NULL, 0},
    {"strpbrk_musl_x86_64", "strpbrk",
     kStrpbrkMuslPattern, kStrpbrkMuslMask, sizeof(kStrpbrkMuslPattern),
     NULL, 0},
    {"strtok_r_musl_x86_64", "strtok_r",
     kStrtokRMuslPattern, kStrtokRMuslMask, sizeof(kStrtokRMuslPattern),
     NULL, 0},
    {"strcmp_musl_x86_64", "strcmp",
     kStrcmpMuslPattern, kStrcmpMuslMask, sizeof(kStrcmpMuslPattern),
     NULL, 0},
};

#define FBX_NUM_FINGERPRINTS                                                 \
  ((int)(sizeof(kFingerprints) / sizeof(kFingerprints[0])))

/* Threshold above which the pattern's intrinsic specificity is high enough
 * to skip the function-boundary check entirely.  16 bytes of structured
 * opcode + immediate is essentially impossible to match by accident inside
 * an unrelated function body — verified empirically against Alpine's
 * busybox 1.36 binary (no false positives at all). */
#define FBX_FP_BOUNDARY_CHECK_BELOW 16

/* True if byte `b` is plausibly an inter-function pad/end byte. */
static inline bool IsFunctionBoundaryByte(u8 b) {
  return b == 0xc3 ||  /* ret near                                          */
         b == 0x90 ||  /* nop                                               */
         b == 0xcc ||  /* int3                                              */
         b == 0xff;    /* final byte of jmp/call rel32 displacement         */
}

/* Match `pat`/`mask` against `data[i..i+len]`, defending against running
 * past the end of `data`. */
static bool MatchPattern(const u8 *data, size_t data_len, size_t i,
                         const u8 *pat, const u8 *mask, size_t pat_len) {
  size_t k;
  if (i + pat_len > data_len) return false;
  for (k = 0; k < pat_len; ++k) {
    if ((data[i + k] & mask[k]) != (pat[k] & mask[k])) return false;
  }
  return true;
}

/* firebox#1R5: a prefilter over the first FBX_FP_INDEX bytes of every
 * fingerprint. index[k][b] is the set (a bitset over kFingerprints) of
 * fingerprints whose byte k can be b under its mask, or whose pattern is
 * shorter than k + 1. A position is tried only for the fingerprints in
 * index[0][s[i]] & index[1][s[i+1]] & index[2][s[i+2]], so almost every
 * byte costs three loads instead of FBX_NUM_FINGERPRINTS MatchPattern
 * calls. Candidates are tried in kFingerprints order and MatchPattern still
 * decides, so the matches are exactly the old loop's. The per-byte,
 * per-fingerprint scan took 35 s of host time on the 219 MB of executable
 * segments of a 310 MB executable (Claude Code 2.1.352, whose .symtab has
 * no libc names, so the symbol path registers nothing) before its first
 * instruction. */
#define FBX_FP_INDEX 3
typedef char FbxFingerprintsFitInABitset[FBX_NUM_FINGERPRINTS <= 64 ? 1 : -1];

static void InitFingerprintIndex(u64 index[FBX_FP_INDEX][256]) {
  int k, b, f;
  for (k = 0; k < FBX_FP_INDEX; ++k) {
    for (b = 0; b < 256; ++b) {
      index[k][b] = 0;
      for (f = 0; f < FBX_NUM_FINGERPRINTS; ++f) {
        const struct ThunkFingerprint *fp = &kFingerprints[f];
        if ((size_t)k < fp->pattern_len &&
            (b & fp->mask[k]) != (fp->pattern[k] & fp->mask[k])) {
          continue;
        }
        index[k][b] |= (u64)1 << f;
      }
    }
  }
}

/* Scan one PT_LOAD segment for fingerprint matches.  `seg` is the host
 * pointer to the segment bytes (image + offset); `seg_len` is its filesz;
 * `seg_vaddr_base` is the guest vaddr of the first byte after the aslr
 * skew has been applied.  Returns the number of thunks registered. */
static int ScanSegment(struct System *sys, const u8 *seg, size_t seg_len,
                       u64 seg_vaddr_base) {
  int registered = 0;
  size_t i;
  u64 index[FBX_FP_INDEX][256];
  InitFingerprintIndex(index);
  for (i = 0; i + 1 < seg_len; ++i) {
    int f;
    u64 cand = index[0][seg[i]];
    /* Near the end, positions past the segment filter nothing; MatchPattern
     * bounds-checks every candidate anyway. */
    if (i + 1 < seg_len) cand &= index[1][seg[i + 1]];
    if (i + 2 < seg_len) cand &= index[2][seg[i + 2]];
    if (!cand) continue;
    for (f = 0; f < FBX_NUM_FINGERPRINTS; ++f) {
      const struct ThunkFingerprint *fp = &kFingerprints[f];
      const struct ThunkRegistryEntry *re;
      u64 pc;
      if (!(cand >> f & 1)) continue;
      if (!MatchPattern(seg, seg_len, i, fp->pattern, fp->mask,
                        fp->pattern_len)) {
        continue;
      }
      /* Function-boundary heuristic.  For patterns >= 16 bytes the intrinsic
       * specificity (structured opcodes + immediates) is high enough that
       * we trust the match without checking the preceding byte.  Shorter
       * patterns are required to be preceded by a plausible pad/end byte
       * OR be 16-byte aligned. */
      if (fp->pattern_len < FBX_FP_BOUNDARY_CHECK_BELOW && i > 0 &&
          !IsFunctionBoundaryByte(seg[i - 1]) && (i & 15) != 0) {
        continue;
      }
      /* Per-fingerprint disambiguation.  Used by strcpy/strncpy (which share
       * an identical 16-byte prologue) to follow the embedded `call rel32`
       * and inspect the callee's prologue.  See VerifyStrcpy/VerifyStrncpy. */
      if (fp->verify && !fp->verify(seg, seg_len, i)) {
        continue;
      }
      /* Already registered (e.g. a longer-pattern match earlier) — skip. */
      re = LookupRegistry(fp->thunk_name);
      if (!re) continue;
      pc = seg_vaddr_base + (u64)i;
      /* RecordEntry does its own name-based dedup. */
      RecordEntry(&sys->thunks, pc, re->name, re->trampoline);
      TraceLine("[thunk-fp] matched", fp->id, pc);
      ++registered;
      /* Advance past this match so we don't re-test overlapping windows
       * for the same fingerprint.  pat_len-1 because the loop will i++. */
      i += fp->pattern_len - 1;
      break;
    }
  }
  return registered;
}

int FbxThunksScanFromText(struct System *sys, Elf64_Ehdr_ *ehdr, size_t esize,
                          i64 aslr) {
  Elf64_Phdr_ *phdr;
  u16 phnum, p;
  int total = 0;
  EnsureTraceFlag();
  phnum = Read16(ehdr->phnum);
  for (p = 0; p < phnum; ++p) {
    u32 ptype, pflags;
    u64 poffset, pvaddr, pfilesz;
    const u8 *seg;
    phdr = GetElfProgramHeaderAddress(ehdr, esize, p);
    if (!phdr) continue;
    ptype = Read32(phdr->type);
    pflags = Read32(phdr->flags);
    if (ptype != PT_LOAD_) continue;
    if (!(pflags & PF_X_)) continue;
    poffset = Read64(phdr->offset);
    pvaddr = Read64(phdr->vaddr);
    pfilesz = Read64(phdr->filesz);
    /* Defensive bounds check — a malformed ELF could point outside the
     * mapped image; we'd then read uninitialised host memory. */
    if (poffset > esize || pfilesz > esize - poffset) continue;
    seg = (const u8 *)ehdr + poffset;
    total += ScanSegment(sys, seg, (size_t)pfilesz, pvaddr + (u64)aslr);
  }
  if (g_thunk_trace) {
    char buf[80];
    int len = snprintf(buf, sizeof(buf),
                       "[thunk-fp] scan done: %d entries registered\n", total);
    if (len > 0) (void)write(2, buf, (size_t)len);
  }
  return total;
}
