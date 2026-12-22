#ifndef BLINK_SIGNAL_H_
#define BLINK_SIGNAL_H_
#include "blink/machine.h"

// What a handler, sigtimedwait or a signalfd learns about one signal: the
// part of Linux's siginfo that follows si_signo, in the shape every sender
// but a fault uses. A POSIX timer has its id and overrun in place of pid and
// uid, and SIGCHLD the child's status in the low half of value.
struct SigInfo {
  int code;
  int err;
  int pid;
  int uid;
  u64 value;
};

bool IsSignalSerious(int);
bool IsSignalQueueable(int);
void SigRestore(struct Machine *);
bool IsSignalIgnoredByDefault(int);
bool IsDiscardedByInit(struct System *, int);
void OnSignal(int, siginfo_t *, void *);
void BlockHostSignals(sigset_t *);
int QueueSignal(struct Machine *, int, const struct SigInfo *);
bool TakeSignal(struct Machine *, int, struct SigInfo *);
int EnqueueSignal(struct Machine *, int, const struct SigInfo *);
int EnqueueProcessSignal(struct Machine *, int, const struct SigInfo *);
void DropPendingSignal(struct System *, int);
void ForgetPendingSignals(struct Machine *);
void ClearPendingSignals(struct Machine *);
void SetSignalLeader(struct Machine *);
void InheritSignals(struct Machine *, struct Machine *);
void WakeForSharedSignals(struct System *, struct Machine *, u64);
void RouteSharedSignals(struct Machine *);
u64 SharedPendingSignals(void);
int TakeSharedSignal(u64, struct SigInfo *);
u64 DueSignals(struct Machine *);
void DeliverSignal(struct Machine *, int, int);
void DeliverSignalInfo(struct Machine *, int, const struct SigInfo *);
void TerminateSignal(struct Machine *, int, int);
int ConsumeSignal(struct Machine *, int *);
void CheckUnmasked(struct Machine *);
void DeliverSignalToUser(struct Machine *, int, int);

#endif /* BLINK_SIGNAL_H_ */
