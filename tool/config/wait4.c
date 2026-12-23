// checks if wait4() works, and tells what the child used (firebox#P3J)
// a libc may accept options that don't exist: Blink refuses those itself
#include <errno.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
  int ws;
  pid_t pid;
  struct rusage ru = {0};
  if ((pid = fork()) == -1) return 1;
  if (!pid) {
    while (clock() < CLOCKS_PER_SEC / 20) {
    }
    _exit(7);
  }
  if (wait4(pid, &ws, 0, &ru) != pid) return 2;
  if (!WIFEXITED(ws) || WEXITSTATUS(ws) != 7) return 3;
  if (!ru.ru_utime.tv_sec && !ru.ru_utime.tv_usec &&
      !ru.ru_stime.tv_sec && !ru.ru_stime.tv_usec) return 4;
  if (wait4(-1, &ws, 0, &ru) != -1 || errno != ECHILD) return 5;
  return 0;
}
