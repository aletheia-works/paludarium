/* copy_file_range at the greatest size of a file, before a file's start and
   past RLIMIT_FSIZE: which error comes first. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

static volatile sig_atomic_t signals;

static void caught(int number) {
    (void)number;
    signals++;
}

int main(void) {
    static const int64_t froms[] = {0, 9, 10, 11, INT64_MAX, -1, -5, -11, INT64_MIN};
    static const int64_t tos[] = {0, 4, 8, INT64_MAX, INT64_MAX - 1, INT64_MAX - 3, INT64_MAX - 10, -1, -5, -11, INT64_MIN};
    static const uint64_t lengths[] = {0, 1, 5, 10, 1ull << 40, INT64_MAX, UINT64_MAX};
    int in = memfd_create("in", 0), out = memfd_create("out", 0);
    if (in < 0 || out < 0 || write(in, "0123456789", 10) != 10) return 1;
    signal(SIGXFSZ, caught);
    for (int limited = 0; limited < 2; limited++) {
        struct rlimit limit;
        if (getrlimit(RLIMIT_FSIZE, &limit)) return 1;
        limit.rlim_cur = limited ? 8 : RLIM_INFINITY;
        if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
        /* The last round copies within one file. */
        for (int same = 0; same < 2; same++)
            for (unsigned f = 0; f < COUNT(froms); f++)
                for (unsigned t = 0; t < COUNT(tos); t++) {
                    printf("%s%s from %lld to %lld:", limited ? "limited " : "", same ? "same" : "other", (long long)froms[f], (long long)tos[t]);
                    for (unsigned l = 0; l < COUNT(lengths); l++) {
                        int64_t from = froms[f], to = tos[t];
                        signals = 0;
                        long copied = syscall(SYS_copy_file_range, in, &from, same ? in : out, &to, lengths[l], 0u);
                        printf(" %ld", copied < 0 ? -(long)errno : copied);
                        if (signals) printf("s%d", (int)signals);
                        if (from != froms[f] + (copied > 0 ? copied : 0) || to != tos[t] + (copied > 0 ? copied : 0)) printf("!");
                        if (ftruncate(out, 0) || ftruncate(in, 0) || pwrite(in, "0123456789", limited ? 8 : 10, 0) < 8) return 1;
                        if (limited) {
                            /* Its last bytes, which the limit keeps out. */
                            limit.rlim_cur = RLIM_INFINITY;
                            if (setrlimit(RLIMIT_FSIZE, &limit) || pwrite(in, "0123456789", 10, 0) != 10) return 1;
                            limit.rlim_cur = 8;
                            if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
                        }
                    }
                    printf("\n");
                }
    }
    printf("the end\n");
    return 0;
}
