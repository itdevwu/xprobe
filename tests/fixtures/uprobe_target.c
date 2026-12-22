#include <pthread.h>
#include <unistd.h>

__attribute__((noinline, visibility("default"))) void xprobe_test_marker(void)
{
    __asm__ volatile("" ::: "memory");
}

/* Long calls on several threads: some are in progress when a probe attaches. */
__attribute__((noinline, visibility("default"))) void xprobe_test_slow_marker(void)
{
    usleep(100000);
}

static void *call_slowly(void *unused)
{
    for (;;) {
        xprobe_test_slow_marker();
    }
    return unused;
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc > 1) {
        pthread_t thread;

        for (int index = 0; index < 4; ++index) {
            if (pthread_create(&thread, NULL, call_slowly, NULL) != 0) {
                return 1;
            }
            usleep(25000);
        }
    }
    for (;;) {
        xprobe_test_marker();
        usleep(10000);
    }
}
