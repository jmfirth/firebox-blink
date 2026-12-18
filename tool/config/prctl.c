// tests for linux prctl(), which the parent-death signal and no_new_privs
// are forwarded to (firebox#DBN)
#include <sys/prctl.h>

int main(int argc, char *argv[]) {
  int sig;
  if (prctl(PR_GET_PDEATHSIG, &sig, 0, 0, 0)) return 1;
  return 0;
}
