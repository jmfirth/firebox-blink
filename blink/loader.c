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
#include "blink/loader.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/osabi.h"
#include "blink/biosrom.h"
#include "blink/builtin.h"
#include "blink/end.h"
#include "blink/endian.h"
#include "blink/flags.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/macros.h"
#include "blink/map.h"
#include "blink/overlays.h"
#include "blink/procfs.h"
#include "blink/random.h"
#include "blink/threadedcode.h"
#include "blink/thunks.h"
#include "blink/tunables.h"
#include "blink/util.h"
#include "blink/vfs.h"
#include "blink/x86.h"

#define READ64(p) Read64((const u8 *)(p))
#define READ32(p) Read32((const u8 *)(p))

static bool CanEmulateImpl(struct Machine *, char **, char ***, bool);

static void LoaderCopy(struct Machine *m, i64 vaddr, size_t amt, void *image,
                       i64 offset, int prot) {
  i64 base;
  bool memory_might_be_write_protected;
  if (!amt) return;
  ELF_LOGF("copy %" PRIx64 "-%" PRIx64 " from %" PRIx64 "-%" PRIx64, vaddr,
           vaddr + amt, offset, offset + amt);
  base = ROUNDDOWN(vaddr, 4096);
  if ((memory_might_be_write_protected =
           (prot & (PROT_READ | PROT_WRITE)) != (PROT_READ | PROT_WRITE) ||
           (!IsJitDisabled(&m->system->jit) &&
            prot == (PROT_READ | PROT_WRITE | PROT_EXEC)))) {
    unassert(!ProtectVirtual(m->system, base, vaddr + amt - base,
                             PROT_READ | PROT_WRITE, false));
  }
  unassert(!CopyToUser(m, vaddr, (u8 *)image + offset, amt));
  if (memory_might_be_write_protected) {
    unassert(!ProtectVirtual(m->system, base, vaddr + amt - base, prot, false));
  }
}

static i64 LoadElfLoadSegment(struct Machine *m, const char *path, void *image,
                              size_t imagesize, const Elf64_Phdr_ *phdr,
                              i64 last_end, int *last_prot, u64 aslr, int fd) {
  i64 bulk;
  size_t amt;
  void *blank;
  int overprot;
  struct System *s = m->system;
  u32 flags = Read32(phdr->flags);
  i64 vaddr = Read64(phdr->vaddr) + aslr;
  i64 memsz = Read64(phdr->memsz);
  i64 offset = Read64(phdr->offset);
  i64 filesz = Read64(phdr->filesz);
  long pagesize = HasLinearMapping() ? FLAG_pagesize : 4096;
  i64 start = ROUNDDOWN(vaddr, pagesize);
  i64 end = ROUNDUP(vaddr + memsz, pagesize);
  long skew = vaddr & (pagesize - 1);
  int prot = (flags & PF_R_ ? PROT_READ : 0) |   //
             (flags & PF_W_ ? PROT_WRITE : 0) |  //
             (flags & PF_X_ ? PROT_EXEC : 0);
  u64 key = SetProtection(prot);

  SYS_LOGF("PT_LOAD %c%c%c [%" PRIx64 ",%" PRIx64 ") %s",  //
           (flags & PF_R_ ? 'R' : '.'),                    //
           (flags & PF_W_ ? 'W' : '.'),                    //
           (flags & PF_X_ ? 'X' : '.'),                    //
           vaddr, vaddr + memsz, path);

  ELF_LOGF("PROGRAM HEADER");
  ELF_LOGF("  path = %s", path);
  ELF_LOGF("  aslr = %" PRIx64, aslr);
  ELF_LOGF("  flags = %s%s%s",          //
           (flags & PF_R_ ? "R" : ""),  //
           (flags & PF_W_ ? "W" : ""),  //
           (flags & PF_X_ ? "X" : ""));
  ELF_LOGF("  vaddr = %" PRIx64, vaddr);
  ELF_LOGF("  memsz = %" PRIx64, memsz);
  ELF_LOGF("  offset = %" PRIx64, offset);
  ELF_LOGF("  filesz = %" PRIx64, filesz);
  ELF_LOGF("  pagesize = %ld", pagesize);
  ELF_LOGF("  start = %" PRIx64, start);
  ELF_LOGF("  end = %" PRIx64, end);
  ELF_LOGF("  skew = %lx", skew);

  if (!memsz) {
    return last_end;
  }
  if (offset > imagesize) {
    ERRF("bad phdr offset");
    exit(127);
  }
  if (filesz > imagesize) {
    ERRF("bad phdr filesz");
    exit(127);
  }
  if (filesz && offset + filesz > imagesize) {
    ERRF("corrupt elf program header");
    exit(127);
  }
  if (end < last_end) {
    ERRF("program headers aren't ordered, expected %" PRIx64 " >= %" PRIx64,
         end, last_end);
    exit(127);
  }
  if (skew != (offset & (pagesize - 1))) {
    WriteErrorString(
        "p_vaddr p_offset skew unequal w.r.t. page size; try either "
        "(1) rebuilding your program using the linker flags: -static "
        "-Wl,-z,common-page-size=65536,-z,max-page-size=65536 or (2) "
        "using `blink -m` to disable the linear memory optimization\n");
    exit(127);
  }

  // on systems with a page size greater than the elf executable (e.g.
  // apple m1) it's possible for the second program header load to end
  // up overlapping the previous one.
  if (HasLinearMapping() && start < last_end) {
    unassert(pagesize > 4096);
    unassert(vaddr < last_end);
    unassert(start == last_end - pagesize);
    unassert(skew + (last_end - vaddr) == pagesize);
    overprot = prot | *last_prot;
    unassert(!ProtectVirtual(m->system, start, pagesize, overprot, false));
    amt = MIN(filesz, last_end - vaddr);
    LoaderCopy(m, vaddr, amt, image, offset, overprot);
    filesz -= amt;
    offset += last_end - vaddr;
    vaddr += last_end - vaddr;
    start = last_end;
    skew = 0;
  }

  // if there's still a skew then the elf program header is documenting
  // the precise byte offset within the file where this program starts.
  // in that case, it's harmless to just round down the mmap request to
  // ingest the previous bytes which shouldn't even need to be cleared.
  if (skew) {
    unassert(skew < pagesize);
    vaddr -= skew;
    offset -= skew;
    if (filesz) {
      filesz += skew;
    }
  }

  // A segment can begin in the last page of the one before. That page goes
  // first, or removing it later would strike it from the new record.
  if (!HasLinearMapping() && start < last_end) {
    unassert(!FreeVirtual(s, start, last_end - start));
  }

  // associate the file name with the memory mapping
  // this makes it possible for debug symbols to be loaded
  if (filesz) {
    key |= PAGE_FILE;
    unassert(AddFileMap(m->system, start, filesz, path, offset));
  }

  // load the aligned program header
  unassert(start <= end);
  unassert(vaddr == start);
  unassert(vaddr + filesz <= end);
  unassert(!(vaddr & (pagesize - 1)));
  unassert(!(start & (pagesize - 1)));
  unassert(!(offset & (pagesize - 1)));
  if (start < end) {
    // it's also harmless to extend the size to the next host page
    // boundary when mapping a file. if some extra bytes go beyond
    // the end of the file then they'll be zero'd and sigbus won't
    // be raised if they're used. if extra file content does exist
    // beyond filesz, then we shall manually bzero() it afterwards
    if ((bulk = ROUNDUP(filesz, pagesize))) {
      // map the bulk of .text directly into memory without copying.
      ELF_LOGF("load %" PRIx64 "-%" PRIx64 " from %" PRIx64 "-%" PRIx64, start,
               start + bulk, offset, offset + bulk);
      if (ReserveVirtual(s, start, bulk, key, fd, offset, 0, 0) == -1) {
        ERRF("failed to map elf program header file data");
        exit(127);
      }
      if ((amt = bulk - filesz)) {
        ELF_LOGF("note: next copy is actually bzero() kludge");
        unassert(blank = calloc(1, amt));
        LoaderCopy(m, start + filesz, amt, blank, 0, prot);
        free(blank);
      }
    }
    start += bulk;
    // allocate any remaining zero-initialized memory
    if (start < end) {
      ELF_LOGF("alloc %" PRIx64 "-%" PRIx64, start, end);
      if (ReserveVirtual(s, start, end - start, key, -1, 0, 0, 0) == -1) {
        ERRF("failed to allocate program header bss");
        exit(127);
      }
    }
  }

  *last_prot = prot;
  s->brk = MAX(s->brk, end);

  if (flags & PF_X_) {
    if (!s->codesize) {
      s->codestart = vaddr;
      s->codesize = memsz;
    } else if (vaddr == s->codestart + s->codesize) {
      s->codesize += memsz;
    }
  }

  return end;
}

static bool IsFreebsdExecutable(Elf64_Ehdr_ *ehdr, size_t size) {
  // APE uses the FreeBSD OS ABI too, but never with ET_DYN
  return Read16(ehdr->type) == ET_DYN_ &&
         ehdr->ident[EI_OSABI_] == ELFOSABI_FREEBSD_ &&
         ehdr->ident[EI_VERSION_] == 1;
}

static bool IsOpenbsdExecutable(struct Elf64_Ehdr_ *ehdr, size_t size) {
  size_t off;
  unsigned i;
  Elf64_Phdr_ *phdr;
  if (Read64(ehdr->phoff) < size) {
    for (i = 0; i < Read16(ehdr->phnum); ++i) {
      off = Read64(ehdr->phoff) + Read16(ehdr->phentsize) * i;
      if (off + Read16(ehdr->phentsize) > size) {
        return false;
      }
      phdr = (Elf64_Phdr_ *)((u8 *)ehdr + off);
      if (Read32(phdr->type) == PT_OPENBSD_RANDOMIZE_) {
        return true;
      }
    }
  }
  return false;
}

static bool IsHaikuExecutable(Elf64_Ehdr_ *ehdr, size_t size) {
#ifdef __HAIKU__
  int i, n;
  bool res = false;
  const char *stab;
  const Elf64_Sym_ *st;
  if ((stab = GetElfStringTable(ehdr, size)) &&
      (st = GetElfSymbolTable(ehdr, size, &n))) {
    for (i = 0; i < n; ++i) {
      if (ELF64_ST_TYPE_(st[i].info) == STT_OBJECT_ &&
          !strcmp(stab + Read32(st[i].name), "_gSharedObjectHaikuVersion")) {
        res = true;
        break;
      }
    }
  }
  return res;
#else
  return false;
#endif
}

static bool IsShebangExecutable(void *image, size_t size) {
  return size >= 2 && ((char *)image)[0] == '#' && ((char *)image)[1] == '!';
}

static void ExplainWhyItCantBeEmulated(const char *path, const char *reason) {
  LOGF("%s: can't emulate: %s", path, reason);
}

static bool IsBinFile(const char *prog) {
  return endswith(prog, ".bin") ||  //
         endswith(prog, ".BIN") ||  //
         endswith(prog, ".img") ||  //
         endswith(prog, ".IMG") ||  //
         endswith(prog, ".raw") ||  //
         endswith(prog, ".RAW");
}

bool IsSupportedExecutable(const char *path, void *image, size_t size) {
  Elf64_Ehdr_ *ehdr;
  if (IsBinFile(path)) {
    return true;
  }
  if (size >= sizeof(Elf64_Ehdr_) && READ32(image) == READ32("\177ELF")) {
    ehdr = (Elf64_Ehdr_ *)image;
    if (Read16(ehdr->type) != ET_EXEC_ &&  //
        Read16(ehdr->type) != ET_DYN_) {
      ExplainWhyItCantBeEmulated(path, "ELF is neither ET_EXEC or ET_DYN");
      return false;
    }
    if (ehdr->ident[EI_CLASS_] == ELFCLASS32_) {
      ExplainWhyItCantBeEmulated(path, "32-bit ELF not supported");
      return false;
    }
    if (Read16(ehdr->machine) != EM_NEXGEN32E_ &&
        !(A64OsAbi() && Read16(ehdr->machine) == EM_AARCH64_)) {
      ExplainWhyItCantBeEmulated(path, "unsupported ELF machine");
      return false;
    }
    if (IsFreebsdExecutable(ehdr, size)) {
      ExplainWhyItCantBeEmulated(path, "ELF is FreeBSD executable");
      return false;
    }
    if (IsOpenbsdExecutable(ehdr, size)) {
      ExplainWhyItCantBeEmulated(path, "ELF is OpenBSD executable");
      return false;
    }
    if (IsHaikuExecutable(ehdr, size)) {
      ExplainWhyItCantBeEmulated(path, "ELF is Haiku executable");
      return false;
    }
#if defined(__ELF__) && !defined(__linux)
    LOGF("blink believes %s is an x86_64-linux executable", path);
#endif
    return true;
  }
  if (size >= 4096 && (READ64(image) == READ64("MZqFpD='") ||
                       READ64(image) == READ64("jartsr='"))) {
    return true;
  }
  if (!IsShebangExecutable(image, size)) {
    ExplainWhyItCantBeEmulated(path, "not ELF, not APE, and not a .bin file");
  }
  return false;
}

static void LoadFlatExecutable(struct Machine *m, uintptr_t base,
                               const char *prog, void *image, size_t imagesize,
                               int fd) {
  int prot = 0;
  Elf64_Phdr_ phdr;
  i64 end = INT64_MIN;
  Write32(phdr.type, PT_LOAD_);
  Write32(phdr.flags, PF_X_ | PF_R_ | PF_W_);
  Write64(phdr.offset, 0);
  Write64(phdr.vaddr, base);
  Write64(phdr.filesz, imagesize);
  Write64(phdr.memsz, ROUNDUP(imagesize + kRealSize, 4096));
  LoadElfLoadSegment(m, prog, image, imagesize, &phdr, end, &prot, 0, fd);
  m->ip = base;
}

static i64 ChooseAslr(const Elf64_Ehdr_ *ehdr, size_t size, i64 dflt,
                      i64 *base) {
  i64 aslr;
  if (GetElfMemorySize(ehdr, size, base) <= 0) {
    ERRF("couldn't determine boundaries of loaded executable");
    exit(127);
  }
  if (Read16(ehdr->type) == ET_DYN_ && !*base) {
    aslr = dflt;
    ELF_LOGF("choosing base skew %" PRIx64 " because dynamic", aslr);
  } else {
    aslr = 0;
    ELF_LOGF("won't skew base since not dynamic");
  }
  *base += aslr;
  if (!(*base & ~(FLAG_pagesize - 1))) {
    ERRF("won't load program to null base address");
    exit(127);
  }
  return aslr;
}

static bool LoadElf(struct Machine *m,  //
                    struct Elf *elf,    //
                    Elf64_Ehdr_ *ehdr,  //
                    size_t esize,       //
                    int fd) {
  int i, prot;
  Elf64_Phdr_ *phdr;
  i64 end = INT64_MIN;
  bool execstack = true;
  if (Read16(ehdr->machine) == EM_AARCH64_) m->system->abi = A64OsAbi();
  elf->aslr = ChooseAslr(ehdr, esize, m->system->brk, &elf->base);
  m->ip = elf->at_entry = elf->aslr + Read64(ehdr->entry);
  m->cs.sel = USER_CS_LINUX;
  m->ss.sel = USER_DS_LINUX;
  elf->at_phdr = elf->base + Read64(ehdr->phoff);
  elf->at_phent = Read16(ehdr->phentsize);
  elf->at_phnum = 0;
  for (prot = i = 0; i < Read16(ehdr->phnum); ++i) {
    ++elf->at_phnum;
    phdr = (Elf64_Phdr_ *)((u8 *)ehdr + Read64(ehdr->phoff) +
                           Read16(ehdr->phentsize) * i);
    switch (Read32(phdr->type)) {
      case PT_GNU_STACK_:
        execstack = false;
        break;
      case PT_LOAD_:
        end = LoadElfLoadSegment(m, elf->execfn, ehdr, esize, phdr, end, &prot,
                                 elf->aslr, fd);
        break;
      case PT_INTERP_:
        elf->interpreter = (char *)ehdr + Read64(phdr->offset);
        if (elf->interpreter[Read64(phdr->filesz) - 1]) {
          ELF_LOGF("elf interpreter not nul terminated");
          exit(127);
        }
        break;
      default:
        break;
    }
  }
  if (elf->interpreter) {
    int fd;
    i64 aslr;
    char ibuf[21];
    struct stat st;
    Elf64_Ehdr_ *ehdri;
    end = INT64_MIN;
    ELF_LOGF("loading elf interpreter %s", elf->interpreter);
    errno = 0;
    SYS_LOGF("LoadInterpreter %s", elf->interpreter);
    if ((fd = VfsOpen(AT_FDCWD, elf->interpreter, O_RDONLY, 0)) == -1 ||
        (VfsFstat(fd, &st) == -1 || !st.st_size) ||
        (ehdri = (Elf64_Ehdr_ *)Mmap(0, st.st_size, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE, fd, 0, "loader")) ==
            MAP_FAILED ||
        !IsSupportedExecutable(elf->interpreter, ehdri, st.st_size) ||
        Read16(ehdri->machine) != Read16(ehdr->machine)) {
      WriteErrorString(elf->interpreter);
      WriteErrorString(": failed to load interpreter (errno ");
      FormatInt64(ibuf, errno);
      WriteErrorString(ibuf);
      WriteErrorString(")\n");
      exit(127);
    }
    aslr = ChooseAslr(
        ehdri, st.st_size,
        elf->aslr ? elf->aslr - (16 * 1024 * 1024) : FLAG_dyninterpaddr,
        &elf->at_base);
    m->ip = elf->at_base + Read64(ehdri->entry);
    for (prot = i = 0; i < Read16(ehdri->phnum); ++i) {
      phdr = GetElfProgramHeaderAddress(ehdri, st.st_size, i);
      switch (Read32(phdr->type)) {
        case PT_LOAD_:
          end = LoadElfLoadSegment(m, elf->interpreter, ehdri, st.st_size, phdr,
                                   end, &prot, aslr, fd);
          break;
        default:
          break;
      }
    }
    unassert(!Munmap(ehdri, st.st_size));
    unassert(!VfsClose(fd));
  }
  /* Firebox Phase-1 ELF-perf thunk routing — walk the just-loaded ELF's
   * symbol table; record entry-PCs for recognised libc primitives so
   * ExecuteInstruction can short-circuit them.  Statically-linked binaries
   * may carry .symtab/.dynsym (non-stripped: e.g. protoc) or may not
   * (stripped: Alpine's musl-static busybox / jq, the dominant bench
   * corpus per work/tracks/elf-performance/phase-1-thunking/phase-1-report.md).
   * When the symbol-table path returns 0 entries, fall back to Phase 1.4
   * machine-code fingerprinting — see thunks.h for the rationale and the
   * per-fingerprint coverage table. */
  // Both the calling convention and the fingerprints are x86-64 only.
  // An exec across architectures must still retire the old registrations.
  if (Read16(ehdr->machine) == EM_NEXGEN32E_) {
    FbxThunksRegisterFromElf(m->system, ehdr, esize, elf->aslr);
    if (m->system->thunks.count == 0) {
      FbxThunksScanFromText(m->system, ehdr, esize, elf->aslr);
    }
  } else {
    FbxThunksClear(m->system);
  }
  /* Phase 2 Tier 1: invalidate any threaded-code blocks compiled against
   * the prior thunk set / prior code mapping.  An exec() lands here with
   * fresh code at fresh PCs, so the cache from the previous program is
   * never valid.  (NewSystem also zero-initialises sys->tc; this call
   * covers the exec-replace case where the System persists.) */
  FbxTcInvalidate(m);
  return execstack;
}

void BootProgram(struct Machine *m,  //
                 struct Elf *elf,    //
                 u8 bootdrive) {
  int fd;
  SetDefaultBiosIntVectors(m);
  memset(m->beg, 0, sizeof(m->beg));  // reinitialize registers
  memset(m->seg, 0, sizeof(m->seg));
  m->flags = SetFlag(m->flags, FLAGS_IF, 1);
  m->ip = 0x7c00;
  elf->base = 0x7c00;
  Write64(m->sp, 0x6f00);  // following QEMU
  m->dl = bootdrive;
  SetDefaultBiosDataArea(m);
  memset(m->system->real + 0x500, 0, kBiosOptBase - 0x500);
  memset(m->system->real + 0x00100000, 0, kRealSize - 0x00100000);
  if ((fd = VfsOpen(AT_FDCWD, m->system->elf.prog, O_RDONLY, 0)) == -1 ||
      VfsRead(fd, m->system->real + 0x7c00, 512) <= 0) {
    // if we failed to load the boot sector for whatever reason, then...
    // ...arrange to invoke int 0x18 (diskless boot hook)
    // TODO: maybe error out more quickly?
    Write16(m->system->real + 0x7c00, 0x18CD);
  }
  VfsClose(fd);
  SetWriteAddr(m, 0x7c00, 512);
}

static int GetElfHeader(char ehdr[64], const char *prog, const char *image) {
  int c, i;
  const char *p;
  for (p = image; p < image + 4096; ++p) {
    if (READ64(p) != READ64("printf '")) {
      continue;
    }
    for (i = 0, p += 8; p + 3 < image + 4096 && (c = *p++) != '\'';) {
      if (c == '\\') {
        if ('0' <= *p && *p <= '7') {
          c = *p++ - '0';
          if ('0' <= *p && *p <= '7') {
            c *= 8;
            c += *p++ - '0';
            if ('0' <= *p && *p <= '7') {
              c *= 8;
              c += *p++ - '0';
            }
          }
        }
      }
      if (i < 64) {
        ehdr[i++] = c;
      } else {
        ERRF("%s: ape printf elf header too long\n", prog);
        return -1;
      }
    }
    if (i != 64) {
      ERRF("%s: ape printf elf header too short\n", prog);
      return -1;
    }
    if (READ32(ehdr) != READ32("\177ELF")) {
      ERRF("%s: ape printf elf header didn't have elf magic\n", prog);
      return -1;
    }
    return 0;
  }
  ERRF("%s: printf statement not found in first 4096 bytes\n", prog);
  return -1;
}

static void FreeProgName(void) {
  free(g_progname);
}

static int CheckExecutableFile(const char *prog, const struct stat *st) {
  if (!S_ISREG(st->st_mode)) {
    LOGF("execve needs regular file");
    errno = EACCES;
    return -1;
  }
  if (!(st->st_mode & 0111) && !IsBinFile(prog)) {
    LOGF("execve needs chmod +x");
    errno = EACCES;
    return -1;
  }
  if (!st->st_size) {
    LOGF("executable file empty");
    errno = ENOEXEC;
    return -1;
  }
  return 0;
}

// SHELL RUNS
//   ./script.sh foo bar
// SCRIPT HAS
//   #!/bin/interp one arg
// BLINK DOES
//   AT_EXECFN = ./script.sh
//   argv[0] = /bin/interp
//   argv[1] = one arg
//   argv[2] = ./script.sh
//   argv[3] = foo
//   argv[4] = bar
static bool HasShebang(struct Machine *m, const char *p, size_t n, char **prog,
                       char **args) {
  char *b;
  size_t i, j, t;
  n = MIN(n, kMaxShebang);
  if (n < 4) return false;
  if (p[0] != '#') return false;
  if (p[1] != '!') return false;
  if (!(b = (char *)AddToFreeList(m, calloc(1, n + 1)))) return false;
  for (t = 0, j = 0, i = 2; i < n; ++i) {
    if (!(32 <= p[i] && p[i] < 0177) && p[i] != '\n') return false;
    if (!t) {
      // STATE 0: COPY INTERPRETER FILENAME
      if (p[i] == ' ') {
        *prog = b;
        b = 0;
        j = 0;
        t = 1;
      } else if (p[i] == '\n') {
        *prog = b;
        *args = 0;
        return true;
      } else {
        b[j++] = p[i];
        b[j] = 0;
      }
    } else if (t == 1) {
      // STATE 1: HANDLE SPACES BETWEEN INTERPRETER AND ITS ARGS
      if (p[i] == ' ') {
        // do nothing
      } else if (p[i] == '\n') {
        *args = 0;
        return true;
      } else {
        if (!(b = (char *)AddToFreeList(m, calloc(1, n + 1)))) return false;
        b[j++] = p[i];
        b[j] = 0;
        t = 2;
      }
    } else if (t == 2) {
      // STATE 2: COPY INTERPRETER ARGS AS A SINGLE ARGUMENT
      if (p[i] == '\n') {
        *args = b;
        return true;
      } else {
        b[j++] = p[i];
        b[j] = 0;
      }
    } else {
      __builtin_unreachable();
    }
  }
  return false;
}

static size_t CountStrList(char **a) {
  size_t n = 0;
  while (*a++) ++n;
  return n;
}

static char **ConcatStrLists(struct Machine *m, char **a, char **b) {
  size_t i, n;
  char **c, *e;
  if ((c = (char **)AddToFreeList(
           m, malloc(((n = CountStrList(a) + CountStrList(b)) + 2) *
                     sizeof(*c))))) {
    i = 0;
    while ((e = *a++)) c[i++] = e;
    while ((e = *b++)) c[i++] = e;
    unassert(i == n);
    c[i++] = 0;
    c[i] = 0;
  }
  return c;
}

// firebox#1DB: the program an execve named by descriptor (/proc/self/fd/N,
// /dev/fd/N, execveat), opened before the guest's close-on-exec descriptors
// close, as Linux opens it. The next CanEmulateExecutable reads it and the
// next LoadProgram takes it (and exe, the path /proc/self/exe names).
static int g_execfd = -1;
static char *g_execexe;

void SetExecFile(int fd, char *exe) {
  if (g_execfd != -1) VfsClose(g_execfd);
  free(g_execexe);
  g_execfd = fd;
  g_execexe = exe;
}

static int CanEmulateData(struct Machine *m, char **prog, char ***argv,
                          bool isfirst, char *img, size_t imglen) {
  char **newargv;
  char *interp[3] = {0};
  if (IsSupportedExecutable(*prog, img, imglen)) {
    return 1;
  } else if (isfirst && HasShebang(m, img, imglen, interp, interp + 1) &&
             CanEmulateImpl(m, interp, 0, false) &&
             (newargv = ConcatStrLists(m, interp, *argv))) {
    newargv[1 + !!interp[1]] = *prog;
    *prog = interp[0];
    *argv = newargv;
    return 2;
  } else {
    return 0;
  }
}

// The arm64 software MMU fills PT_LOAD from fd. Mapping the full image
// as well makes WASIX materialize a second copy just to read the headers.
// Use the prefix only if every byte the loader dereferences is present.
// APE, flat binaries, x86 thunk discovery, unusual layouts and linear
// mappings still use the full image.
static void *MapProgram(int fd, const char *prog, size_t size, bool *prefix) {
  *prefix = false;
#if defined(BLINK_A64) && defined(__wasm__)
  const size_t n = 4096;
  if (size > n && !HasLinearMapping() && !IsBinFile(prog)) {
    Elf64_Ehdr_ *eh = malloc(n);
    if (eh && VfsPread(fd, eh, n, 0) == n &&
        READ32(eh) == READ32("\177ELF") &&
        Read16(eh->machine) == EM_AARCH64_ &&
        Read16(eh->phentsize) == sizeof(Elf64_Phdr_)) {
      u64 off = Read64(eh->phoff);
      unsigned count = Read16(eh->phnum);
      if (off <= n && count <= (n - off) / sizeof(Elf64_Phdr_)) {
        unsigned i;
        for (i = 0; i < count; ++i) {
          const Elf64_Phdr_ *ph = (const Elf64_Phdr_ *)((u8 *)eh + off) + i;
          if (Read32(ph->type) == PT_INTERP_) {
            u64 a = Read64(ph->offset), len = Read64(ph->filesz);
            if (!len || a >= n || len > n - a) break;
          }
        }
        if (i == count) {
          *prefix = true;
          return eh;
        }
      }
    }
    free(eh);
  }
#endif
  return Mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0, "loader");
}

void LoadProgram(struct Machine *m, char *execfn, char *prog, char **args,
                 char **vars, const char *biosprog) {
  int fd;
  i64 stack;
  void *map;
  int status;
  char tmp[64];
  bool isfirst, prefix;
  long pagesize;
  size_t mapsize;
  bool execstack;
  struct stat st;
  struct Elf *elf;
  static bool once;
  if (!once) {
    atexit(FreeProgName);
    once = true;
  }
  int execfd = g_execfd;     // firebox#1DB
  char *execexe = g_execexe;
  g_execfd = -1;
  g_execexe = 0;
  elf = &m->system->elf;
  m->system->loaded = false;
  {
    // the thread name execve gives: the basename of the path it was asked to
    // run (a script's, not its interpreter's), at most 15 bytes (#TJA)
    const char *base = strrchr(execfn, '/');
    memset(m->comm, 0, sizeof(m->comm));
    strncpy(m->comm, base ? base + 1 : execfn, sizeof(m->comm) - 1);
  }
  unassert(GetRandom(elf->rng, sizeof(elf->rng), 0) == sizeof(elf->rng));
  for (isfirst = true;;) {
    unassert(prog);
    elf->execfn = execfn;
    elf->prog = prog;
    elf->interpreter = 0;
    elf->at_phdr = 0;
    elf->at_base = -1;
    elf->at_phent = 56;
    free(g_progname);
    g_progname = strdup(prog);
    SYS_LOGF("LoadProgram %s", prog);
    if (isfirst && execfd != -1) {
      fd = execfd;
      execfd = -1;
    } else {
      fd = VfsOpen(AT_FDCWD, prog, O_RDONLY, 0);
    }
    if (fd == -1 || VfsFstat(fd, &st) == -1 || CheckExecutableFile(prog, &st) == -1 ||
        (map = MapProgram(fd, prog, (mapsize = st.st_size), &prefix)) == MAP_FAILED) {
      WriteErrorString(prog);
      WriteErrorString(": failed to load executable (errno ");
      FormatInt64(tmp, errno);
      WriteErrorString(tmp);
      WriteErrorString(")\n");
      exit(127);
    }
    status = CanEmulateData(m, &prog, &args, isfirst, (char *)map, mapsize);
    if (!status) {
      WriteErrorString("\
error: unsupported executable; we need:\n\
- x86_64-linux elf executables\n\
- flat executables (.bin files)\n\
- actually portable executables (MZqFpD/jartsr)\n\
- scripts with #!shebang meeting above criteria\n");
      exit(127);
    } else if (status == 1) {
      break;  // file is a real executable
    } else if (status == 2) {
      // turns out it's a shell script
      if (isfirst) {
        // start over using the shebang interpreter instead
        unassert(!VfsMunmap(map, mapsize));
        unassert(!VfsClose(fd));
        isfirst = false;
      } else {
        LOGF("shell scripts can't interpret shell scripts");
        exit(127);
      }
    } else {
      __builtin_unreachable();
    }
  }
  ResetCpu(m);
  m->system->codesize = 0;
  m->system->codestart = 0;
  m->system->brk = FLAG_imagestart;
  m->system->automap = FLAG_automapstart;
  if (HasLinearMapping()) {
    m->system->brk ^= Read64(elf->rng) & FLAG_aslrmask;
    m->system->automap ^= (Read64(elf->rng) & FLAG_aslrmask);
  }
  if (m->mode.genmode == XED_GEN_MODE_REAL) {
    LoadBios(m, biosprog);
    if (endswith(prog, ".com") ||  //
        endswith(prog, ".COM")) {
      // cosmo convention (see also binbase)
      AddFileMap(m->system, 4 * 1024 * 1024, 512, prog, 0);
    } else {
      // sectorlisp convention
      AddFileMap(m->system, 0, 512, prog, 0);
    }
  } else {
    m->flags = SetFlag(m->flags, FLAGS_IF, 1);
    m->system->cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_PG;
    m->system->cr3 = AllocatePageTable(m->system);
    if (IsBinFile(prog)) {
      elf->base = 0x400000;
      LoadFlatExecutable(m, elf->base, prog, map, mapsize, fd);
      execstack = true;
    } else if (READ32(map) == READ32("\177ELF")) {
      execstack = LoadElf(m, elf, (Elf64_Ehdr_ *)map, mapsize, fd);
    } else if (READ64(map) == READ64("MZqFpD='") ||
               READ64(map) == READ64("jartsr='")) {
      m->system->iscosmo = true;
      // Cosmopolitan programs pretty much require at least 47-bit virtual
      // addresses; if the host lacks these, then emulate them w/ software
      if (FLAG_vabits < 47) FLAG_nolinear = true;
      if (GetElfHeader(tmp, prog, (const char *)map) == -1) exit(127);
      memcpy(map, tmp, 64);
      execstack = LoadElf(m, elf, (Elf64_Ehdr_ *)map, mapsize, fd);
    } else {
      unassert(!"impossible condition");
    }
    stack = HasLinearMapping() && FLAG_vabits <= 47 && !kSkew
                ? 0
                : kStackTop - kStackSize;
    if ((stack = ReserveVirtual(
             m->system, stack, kStackSize,
             (m->system->abi == A64OsAbi() ? PAGE_STACK : 0) |
             PAGE_FILE | PAGE_U | PAGE_RW | (execstack ? 0 : PAGE_XD), -1, 0, 0,
             0)) != -1) {
      unassert(AddFileMap(m->system, stack, kStackSize, "[stack]", -1));
      m->system->abi->set_stack(m, stack + kStackSize);
    } else {
      LOGF("failed to reserve stack memory");
      exit(127);
    }
    m->system->loaded = true;  // in case rwx stack is smc write-protected :'(
    LoadArgv(m, execfn, prog, args, vars, elf->rng);
  }
  pagesize = FLAG_pagesize;
  pagesize = MAX(4096, pagesize);
  if (elf->interpreter) {
    elf->interpreter = strdup(elf->interpreter);
  }
  unassert(CheckMemoryInvariants(m->system));
  elf->execfn = strdup(elf->execfn);
  elf->prog = strdup(elf->prog);
  /* firebox#J1B: the guest's /proc/self/exe names this program, as an
     absolute path resolved now (a relative prog would otherwise drift with
     the guest's cwd). */
  free(elf->exe);
  if (execexe && isfirst) {  // the descriptor's file, not /proc/self/fd/N
    elf->exe = execexe;
    execexe = 0;
  } else if (!(elf->exe = realpath(elf->prog, 0))) {
    elf->exe = strdup(elf->prog);
  }
  free(execexe);
  if (prefix) free(map);
  else unassert(!VfsMunmap(map, mapsize));
  unassert(!VfsClose(fd));
  m->system->loaded = true;
#ifndef DISABLE_VFS
  unassert(!ProcfsRegisterExe(getpid(), elf->prog));
#endif
}

static bool CanEmulateImpl(struct Machine *m, char **prog, char ***argv,
                           bool isfirst) {
  int fd;
  bool res;
  void *img;
  struct stat st;
  if ((fd = isfirst && g_execfd != -1
                ? VfsDup(g_execfd)
                : VfsOpen(AT_FDCWD, *prog, O_RDONLY | O_CLOEXEC, 0)) == -1) {
  CantEmulate:
    LOGF("%s: can't emulate: %s", *prog, strerror(errno));
    return false;
  }
  unassert(!VfsFstat(fd, &st));
  if (CheckExecutableFile(*prog, &st) == -1) {
    VfsClose(fd);
    return false;
  }
  img = VfsMmap(0, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
  VfsClose(fd);
  if (img == MAP_FAILED) goto CantEmulate;
  res = !!CanEmulateData(m, prog, argv, isfirst, (char *)img, st.st_size);
  unassert(!VfsMunmap(img, st.st_size));
  return res;
}

bool CanEmulateExecutable(struct Machine *m, char **prog, char ***argv) {
  int err;
  bool res;
  err = errno;
  res = CanEmulateImpl(m, prog, argv, true);
  errno = err;
  return res;
}
