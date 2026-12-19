#ifndef BLINK_OSMEMORY_H_
#define BLINK_OSMEMORY_H_
#include "blink/machine.h"
#include "blink/osabi.h"

static inline int OsCopyIn(struct Machine* m, void* dst, i64 addr, u64 n) {
  return m->system->abi->memory->copyin(m, dst, addr, n);
}

static inline int OsCopyOut(struct Machine* m, i64 addr, const void* src,
                            u64 n) {
  return m->system->abi->memory->copyout(m, addr, src, n);
}

static inline int OsStore(struct Machine* m, i64 addr, void* src, u64 n) {
  return m->system->abi->memory->store(m, addr, src, n);
}

static inline bool OsValid(struct Machine* m, i64 addr, i64 n, int prot) {
  return m->system->abi->memory->valid(m, addr, n, prot);
}

static inline void* OsRead(struct Machine* m, i64 addr, size_t n) {
  return m->system->abi->memory->read(m, addr, n);
}

static inline void* OsWrite(struct Machine* m, i64 addr, size_t n) {
  return m->system->abi->memory->write(m, addr, n);
}

static inline void* OsReadWrite(struct Machine* m, i64 addr, size_t n) {
  return m->system->abi->memory->readwrite(m, addr, n);
}

static inline char* OsString(struct Machine* m, i64 addr) {
  return m->system->abi->memory->string(m, addr);
}

static inline u8* OsWord(struct Machine* m, i64 addr) {
  return m->system->abi->memory->word(m, addr);
}

#endif /* BLINK_OSMEMORY_H_ */
