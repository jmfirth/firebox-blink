// checks for eventfd() (firebox#7KG: eventfd2, and signalfd built on it)
// EFD_SEMAPHORE isn't asked for: Blink counts those itself
#include <stdint.h>
#include <sys/eventfd.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
  int fd;
  uint64_t x = 3;
  if ((fd = eventfd(0, 0)) == -1) return 1;
  if (write(fd, &x, 8) != 8) return 2;
  if (read(fd, &x, 8) != 8 || x != 3) return 3;
  return 0;
}
