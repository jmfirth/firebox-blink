#ifndef BLINK_X86ABI_H_
#define BLINK_X86ABI_H_
#include "blink/linux.h"

struct sigaction_linux {
  u8 handler[8];
  u8 flags[8];
  u8 restorer[8];
  u8 mask[8];
};

struct stat_linux {
  u8 dev[8];
  u8 ino[8];
  u8 nlink[8];
  u8 mode[4];
  u8 uid[4];
  u8 gid[4];
  u8 pad_[4];
  u8 rdev[8];
  u8 size[8];
  u8 blksize[8];
  u8 blocks[8];
  struct timespec_linux atim;
  struct timespec_linux mtim;
  struct timespec_linux ctim;
};

struct siginfo_linux {
  u8 signo[4];
  u8 errno_[4];
  u8 code[4];
  u8 pad1_[4];
  union {
    struct {
      union {
        struct {
          // signals sent by kill() and sigqueue() set these
          u8 pid[4];
          u8 uid[4];
        };
        struct {
          // SIGALRM sets these
          u8 timerid[4];
          u8 overrun[4];
        };
      };
      union {
        u8 value[8];  // provided by third arg of sigqueue(2)
        struct {
          u8 status[4];
          u8 pad2_[4];
          u8 utime[8];
          u8 stime[8];
        };
      };
    };
    struct {
      // SIGILL, SIGFPE, SIGSEGV, SIGBUS, SIGTRAP
      u8 addr[8];
      u8 addr_lsb[2];
      u8 pad3_[6];
      union {
        struct {
          u8 lower[8];
          u8 upper[8];
        };
        u8 pkey[4];
      };
    };
    struct {
      u8 band[8];  // SIGPOLL
      u8 fd[4];
    };
    struct {
      u8 call_addr[8];
      u8 syscall[4];
      u8 arch[4];
    };
    u8 payload[112];
  };
};

struct fpstate_linux {
  u8 cwd[2];
  u8 swd[2];
  u8 ftw[2];
  u8 fop[2];
  u8 rip[8];
  u8 rdp[8];
  u8 mxcsr[4];
  u8 mxcr_mask[4];
  u8 st[8][16];
  u8 xmm[16][16];
  u8 padding_[96];
};

struct ucontext_linux {
  u8 uc__flags[8];
  u8 uc__link[8];
  u8 ss__sp[8];
  u8 ss__flags[4];
  u8 pad0_[4];
  u8 ss_size[8];
  u8 r8[8];
  u8 r9[8];
  u8 r10[8];
  u8 r11[8];
  u8 r12[8];
  u8 r13[8];
  u8 r14[8];
  u8 r15[8];
  u8 rdi[8];
  u8 rsi[8];
  u8 rbp[8];
  u8 rbx[8];
  u8 rdx[8];
  u8 rax[8];
  u8 rcx[8];
  u8 rsp[8];
  u8 rip[8];
  u8 eflags[8];
  u8 cs[2];
  u8 gs[2];
  u8 fs[2];
  u8 ss[2];
  u8 err[8];
  u8 trapno[8];
  u8 oldmask[8];
  u8 cr2[8];
  u8 fpstate[8];
  u8 pad1_[64];
  u8 sigmask[8];
};

struct epoll_event_linux {
  u8 events[4];
  u8 data[8];
};

#endif /* BLINK_X86ABI_H_ */
