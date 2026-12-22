#ifndef BLINK_SIGNAL_H_
#define BLINK_SIGNAL_H_
#include "blink/machine.h"

bool IsSignalSerious(int);
bool IsSignalQueueable(int);
void SigRestore(struct Machine *);
bool IsSignalIgnoredByDefault(int);
bool IsDiscardedByInit(struct System *, int);
void OnSignal(int, siginfo_t *, void *);
void EnqueueSignal(struct Machine *, int);
void EnqueueProcessSignal(struct Machine *, int);
void DropPendingSignal(struct System *, int);
void RouteSharedSignals(struct Machine *);
u64 SharedPendingSignals(void);
int TakeSharedSignal(u64);
void ClearSharedSignals(void);
void DeliverSignal(struct Machine *, int, int);
void DeliverSignalInfo(struct Machine *, int, int, int, int, int);
void DeliverPendingSignal(struct Machine *, int);
void TerminateSignal(struct Machine *, int, int);
int ConsumeSignal(struct Machine *, int *);
void CheckUnmasked(struct Machine *);
void DeliverSignalToUser(struct Machine *, int, int);

#endif /* BLINK_SIGNAL_H_ */
