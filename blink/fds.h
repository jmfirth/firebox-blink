#ifndef BLINK_FDS_H_
#define BLINK_FDS_H_
#include <dirent.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <termios.h>

#include "blink/dll.h"
#include "blink/thread.h"
#include "blink/types.h"

#define FD_CONTAINER(e) DLL_CONTAINER(struct Fd, elem, e)

struct winsize;

struct FdCb {
  int (*close)(int);
  ssize_t (*readv)(int, const struct iovec *, int);
  ssize_t (*writev)(int, const struct iovec *, int);
  int (*poll)(struct pollfd *, nfds_t, int);
  int (*tcgetattr)(int, struct termios *);
  int (*tcsetattr)(int, int, const struct termios *);
  int (*tcgetwinsize)(int, struct winsize *);
  int (*tcsetwinsize)(int, const struct winsize *);
  // optional: `newfd` now names the same open description as `oldfd`
  void (*dup)(int oldfd, int newfd);
};

#ifdef BLINK_A64
#include "blink/atomic.h"
#include "blink/buffer.h"

// What a guest proc descriptor describes: one record of one task of this
// process (tid), or of the machine (cpuinfo, tid 0). Shared by dup, and
// protected by fds.lock. The offset is the host descriptor's own, so it is
// shared across fork as any descriptor's is. A descriptor inherited through
// fork goes on describing the process that opened it: the child holds that
// process's record as it stood at the fork (frozen) and never its own.
// Close drops its reference after unlinking the descriptor from that list.
struct GuestProc {
  _Atomic(int) refs;
  const char *kind;
  int tid;
  bool frozen;
  bool marked;
  struct Buffer record;
  struct Buffer atfork;
};
void DropGuestProc(struct GuestProc *);
#endif

struct Fd {
  u64 id;          // no two of a process ever share one, also over execve
#ifdef BLINK_A64
  struct GuestProc *proc;
#endif
  int fildes;      // file descriptor
  int oflags;      // host O_XXX constants
  int socktype;    // host SOCK_XXX constants
  u8 kind;         // of file, asked at the first write (fds.lock)
  u64 device;      // of a regular file
  u64 inode;
  DIR *dirstream;  // for getdents() lazilly
  _Atomic(i64) dirpos;  // where dirstream is, or is to be once it is opened
  struct Dll elem;
  _Atomic(int) refs;     // the list, and each thread that has it or wants its lock
  _Atomic(bool) closed;  // off the list: fildes may be another file by now
  pthread_mutex_t_ lock;
  const struct FdCb *cb;
  char *path;
  union {
    struct sockaddr sa;
    struct sockaddr_in sin;
    struct sockaddr_in6 sin6;
  } saddr;
};

enum { kFdUnknown, kFdRegular, kFdOther };

struct Fds {
  struct Dll *list;
  int top;                 // the highest number there ever was, for a fork child
  _Atomic(int) receiving;  // recvmsg calls under way that can bring descriptors
  pthread_mutex_t_ lock;
};

struct System;
extern const struct FdCb kFdCbHost;

void InitFds(struct Fds *);
struct Fd *AddFd(struct Fds *, int, int);
struct Fd *ForkFd(struct Fds *, struct Fd *, int, int);
struct Fd *GetFd(struct Fds *, int);
bool LockFd(struct Fd *);
void UnlockFd(struct Fd *);
int CountFds(struct Fds *);
bool RetireFd(struct Fd *);
void ResetFds(struct Fds *);
void CloseUnlistedFds(struct System *, int);
void FreeFd(struct Fd *);
void DestroyFds(struct Fds *);
void InheritFd(struct Fd *);

#endif /* BLINK_FDS_H_ */
