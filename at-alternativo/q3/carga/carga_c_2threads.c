// Processo nativo com 2 threads em laco de CPU (sem GIL): pode usar 2 nucleos = ~200%.
#include <pthread.h>
#include <unistd.h>
static volatile unsigned long x;
static void *gira(void *a) { for (;;) x++; return a; }
int main(void) { pthread_t t[2]; for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, gira, 0); sleep(30); return 0; }
