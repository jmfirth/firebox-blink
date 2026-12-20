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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/osmemory.h"
#include "blink/endian.h"
#include "blink/flag.h"
#include "blink/linux.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/map.h"
#include "blink/syscall.h"
#include "blink/util.h"

#define STACKALIGN 16

#define PUSH_AUXV(k, v) \
  --naux;               \
  *--p = v;             \
  *--p = k

static size_t GetArgListLen(char **p) {
  size_t n;
  for (n = 0; *p; ++p) ++n;
  return n;
}

static i64 PushBuffer(struct Machine *m, void *s, size_t n) {
  i64 sp = m->system->abi->stack(m) - n;
  m->system->abi->set_stack(m, sp);
  unassert(!OsStore(m, sp, s, n));
  return sp;
}

static i64 PushString(struct Machine *m, char *s) {
  if (s) {
    return PushBuffer(m, s, strlen(s) + 1);
  } else {
    return 0;
  }
}

static long GetGuestPageSize(struct Machine *m) {
  if (HasLinearMapping()) {
    return FLAG_pagesize;
  } else {
    return 4096;
  }
}

void LoadArgv(struct Machine *m, char *execfn, char *prog, char **args,
              char **vars, u8 rng[16]) {
  u8 *bytes;
  struct Elf *elf;
  i64 sp, progaddr, *p, *bloc;
  size_t i, narg, nenv, naux, nall;
  elf = &m->system->elf;
  size_t extra = m->system->abi->auxv(m, NULL);
  naux = 10 + extra;
  if (elf->at_entry) {
    naux += 4;
    if (elf->at_base != -1) {
      naux += 1;
    }
  }
  nenv = GetArgListLen(vars);
  narg = GetArgListLen(args);
  nall = 1 + narg + 1 + nenv + 1 + naux * 2;
  bloc = (i64 *)malloc(sizeof(i64) * nall);
  p = bloc + nall;
  progaddr = PushString(m, prog);
  PUSH_AUXV(0, 0);
  PUSH_AUXV(AT_UID_LINUX, getuid());
  PUSH_AUXV(AT_EUID_LINUX, geteuid());
  PUSH_AUXV(AT_GID_LINUX, getgid());
  PUSH_AUXV(AT_EGID_LINUX, getegid());
  PUSH_AUXV(AT_SECURE_LINUX, IsProcessTainted());
  PUSH_AUXV(AT_PAGESZ_LINUX, GetGuestPageSize(m));
  PUSH_AUXV(AT_CLKTCK_LINUX, sysconf(_SC_CLK_TCK));
  PUSH_AUXV(AT_RANDOM_LINUX, PushBuffer(m, rng, 16));
  PUSH_AUXV(AT_EXECFN_LINUX, PushString(m, execfn));
  if (elf->at_entry) {
    PUSH_AUXV(AT_PHDR_LINUX, elf->at_phdr);
    PUSH_AUXV(AT_PHENT_LINUX, elf->at_phent);
    PUSH_AUXV(AT_PHNUM_LINUX, elf->at_phnum);
    PUSH_AUXV(AT_ENTRY_LINUX, elf->at_entry);
    if (elf->at_base != -1) {
      PUSH_AUXV(AT_BASE_LINUX, elf->at_base);
    }
  }
  if (extra) {
    p -= extra * 2;
    naux -= m->system->abi->auxv(m, p);
  }
  unassert(!naux);
#ifdef BLINK_A64
  if (m->system->abi == A64OsAbi()) {
    m->system->auxv_size = (bloc + nall - p) * sizeof(*p);
    memcpy(m->system->auxv, p, m->system->auxv_size);
    size_t size = 0;
    for (i = 0; i < narg; ++i) size += strlen(args[i]) + 1;
    free(m->system->cmdline);
    unassert(m->system->cmdline = (char *)malloc(size + 1));
    m->system->cmdline_size = size;
    for (size = i = 0; i < narg; size += strlen(args[i++]) + 1)
      strcpy(m->system->cmdline + size, args[i]);
  }
#endif
  for (*--p = 0, i = nenv; i--;) *--p = PushString(m, vars[i]);
  for (*--p = 0, i = narg; i--;) *--p = PushString(m, args[i]);
  *--p = narg;
  sp = m->system->abi->stack(m);
  while ((sp - nall * sizeof(i64)) & (STACKALIGN - 1)) --sp;
  sp -= nall * sizeof(i64);
  m->system->abi->set_stack(m, sp);
  m->system->abi->entry(m, progaddr);
  bytes = (u8 *)malloc(nall * 8);
  for (i = 0; i < nall; ++i) {
    Write64(bytes + i * 8, bloc[i]);
  }
  unassert(!OsStore(m, sp, bytes, nall * 8));
  free(bytes);
  free(bloc);
}
