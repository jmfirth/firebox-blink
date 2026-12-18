// checks for timerfd_create() (firebox#7KG)
#include <sys/timerfd.h>
#include <time.h>

int main(int argc, char *argv[]) {
  int fd;
  struct itimerspec its = {{0, 0}, {0, 1000000}};
  // clock 0 is CLOCK_REALTIME in every numbering; WASI spells it differently
  if ((fd = timerfd_create(0, 0)) == -1) return 1;
  if (timerfd_settime(fd, 0, &its, 0)) return 2;
  if (timerfd_gettime(fd, &its)) return 3;
  return 0;
}
