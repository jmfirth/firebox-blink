#ifndef BLINK_FDEVENT_H_
#define BLINK_FDEVENT_H_
#include <stdbool.h>

#include "blink/fds.h"
#include "blink/machine.h"
#include "blink/types.h"

#if defined(HAVE_TIMERFD) && !defined(__linux__) && !defined(__wasi__)
// Blink hands the guest's clock number to the host's timerfd unchanged,
// which is right only where the host's timerfd speaks Linux clock numbering:
// Linux, and the wasix timerfd (whose ABI takes Linux numbers).
#undef HAVE_TIMERFD
#endif

i32 SysEventfd2(struct Machine *, u32, i32);
i32 SysEventfd(struct Machine *, u32);
i32 SysTimerfdCreate(struct Machine *, i32, i32);
i32 SysTimerfdSettime(struct Machine *, i32, i32, i64, i64);
i32 SysTimerfdGettime(struct Machine *, i32, i64);
i32 SysSignalfd4(struct Machine *, i32, i64, u64, i32);
i32 SysSignalfd(struct Machine *, i32, i64, u64);

bool IsSignalWatchedBySignalfd(int);
void SignalfdNotify(int);
void RecordSignalSender(int, int, int, int, int);
void RecordHostSignalSender(int, int, int, int, int);
void GetSignalSender(int, int *, int *, int *, int *);
void DropSignalSender(int);

bool EpollAdopt(int);
bool EpollRemember(int, int, u64, bool *, u64 *);
void EpollRestore(int, int, bool, u64);
u64 EpollRecall(int, int);
const struct FdCb *GetEpollFdCb(void);

#endif /* BLINK_FDEVENT_H_ */
