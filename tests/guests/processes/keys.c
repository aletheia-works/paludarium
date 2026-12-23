/* The key retention service, compared with Linux: add_key, request_key and
   keyctl on user, logon and keyring keys, the thread, process, session and
   user keyrings, possession, permissions and quotas.

   Every case starts a new anonymous session keyring, so that what the
   session it was started in holds does not show. Serial numbers are
   random, so the outputs give only whether two are the same, and the
   lengths and contents of what is read; describe strings name owners,
   which are root's or nobody's on both sides. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define THREAD -1
#define PROCESS -2
#define SESSION -3
#define USER -4
#define USER_SESSION -5

static char *self;

static long e(long r) { return r < 0 ? -errno : r; }

static long add_key(const char *type, const char *description, const void *payload, size_t len,
                    long keyring) {
    return e(syscall(SYS_add_key, type, description, payload, len, keyring));
}
static long request_key(const char *type, const char *description, const char *callout,
                        long keyring) {
    return e(syscall(SYS_request_key, type, description, callout, keyring));
}
static long keyctl(long option, unsigned long a2, unsigned long a3, unsigned long a4,
                   unsigned long a5) {
    return e(syscall(SYS_keyctl, option, a2, a3, a4, a5));
}
static long id_of(long special, int create) { return keyctl(0, special, create, 0, 0); }

/* A result: the value for a length or 0, "serial" for a serial number. */
static void show(const char *label, long r) {
    if (r > 1000)
        printf("%s: serial\n", label);
    else
        printf("%s: %ld\n", label, r);
}
static void same(const char *label, long a, long b) {
    printf("%s: %s\n", label, a > 0 && a == b ? "same" : a > 0 && b > 0 ? "different" : "error");
}
static void describe(const char *label, long id) {
    char text[512];
    memset(text, 0, sizeof text);
    long r = keyctl(6, id, (unsigned long)text, sizeof text, 0);
    if (r < 0)
        printf("%s: %ld\n", label, r);
    else
        printf("%s: %ld %s\n", label, r, text);
}
static void read_key(const char *label, long id, size_t len) {
    char data[256];
    memset(data, '.', sizeof data);
    long r = keyctl(11, id, (unsigned long)data, len, 0);
    if (r < 0 || r > (long)len) {
        printf("%s: %ld untouched=%d\n", label, r, data[0] == '.');
        return;
    }
    printf("%s: %ld %.*s\n", label, r, (int)r, data);
}
/* The serial numbers keyring `id` links, as indices of `known`, -1 for
   others, sorted as they come (the order is Linux's hash order). */
static void links(const char *label, long id, const long *known, int count) {
    int32_t serials[64];
    long r = keyctl(11, id, (unsigned long)serials, sizeof serials, 0);
    printf("%s: %ld", label, r);
    if (r > 0) {
        int marks[64] = {0};
        for (long i = 0; i < r / 4; i++)
            for (int k = 0; k < count; k++)
                if (serials[i] == known[k]) marks[k]++;
        printf(" [");
        for (int k = 0; k < count; k++) printf("%d", marks[k]);
        printf("]");
    }
    printf("\n");
}
static void start_session(void) {
    if (keyctl(1, 0, 0, 0, 0) < 0) {
        printf("join failed\n");
        exit(1);
    }
}

static int case_calls(void) {
    start_session();
    long session = id_of(SESSION, 0);
    show("session", session);
    describe("describe session", session);
    char caps[4] = {9, 9, 9, 9};
    show("capabilities", keyctl(31, (unsigned long)caps, sizeof caps, 0, 0));
    printf("capabilities beyond: %d %d\n", caps[2], caps[3]);

    long k1 = add_key("user", "k1", "hello", 5, SESSION);
    show("add user", k1);
    describe("describe user", k1);
    read_key("read", k1, 100);
    read_key("read short", k1, 2);
    show("read length", keyctl(11, k1, 0, 0, 0));
    same("add again updates", add_key("user", "k1", "world!", 6, SESSION), k1);
    read_key("read updated", k1, 100);
    show("update", keyctl(2, k1, (unsigned long)"abc", 3, 0));
    read_key("read update", k1, 100);
    show("update empty", keyctl(2, k1, 0, 0, 0));
    show("update too long", keyctl(2, k1, (unsigned long)"x", 4097, 0));
    show("update keyring", keyctl(2, session, (unsigned long)"x", 1, 0));
    same("search", keyctl(10, SESSION, (unsigned long)"user", (unsigned long)"k1", 0), k1);
    show("search missing", keyctl(10, SESSION, (unsigned long)"user", (unsigned long)"none", 0));
    show("search unknown type", keyctl(10, SESSION, (unsigned long)"nonesuch", (unsigned long)"k1", 0));
    same("search finds the keyring itself",
         keyctl(10, SESSION, (unsigned long)"keyring", (unsigned long)"_ses", 0), session);
    same("request", request_key("user", "k1", NULL, 0), k1);
    show("request missing", request_key("user", "none", NULL, 0));
    show("request unknown type", request_key("nonesuch", "k1", NULL, 0));
    show("request no description", request_key("user", NULL, NULL, 0));

    show("unknown type", add_key("nonesuch", "x", "1", 1, SESSION));
    show("kernel type", add_key(".request_key_auth", "x", "1", 1, SESSION));
    show("empty type", add_key("", "x", "1", 1, SESSION));
    show("long type", add_key("0123456789012345678901234567890123", "x", "1", 1, SESSION));
    show("dot keyring", add_key("keyring", ".x", NULL, 0, SESSION));
    show("dot user", add_key("user", ".x", "1", 1, SESSION) > 0);
    show("no description", add_key("user", NULL, "1", 1, SESSION));
    show("empty description", add_key("user", "", "1", 1, SESSION));
    show("empty payload", add_key("user", "e", NULL, 0, SESSION));
    show("big payload", add_key("user", "b", "1", 32768, SESSION));
    show("huge payload", add_key("user", "b", "1", 1 << 20, SESSION));
    show("bad payload", add_key("user", "b", (void *)8, 10, SESSION));
    show("keyring payload", add_key("keyring", "r", "1", 1, SESSION));
    show("into a user key", add_key("user", "x", "1", 1, k1));
    show("into nothing", add_key("user", "x", "1", 1, 0));
    show("into group", add_key("user", "x", "1", 1, -6));
    show("into requestor", add_key("user", "x", "1", 1, -8));
    show("into -12", add_key("user", "x", "1", 1, -12));
    show("into missing", add_key("user", "x", "1", 1, 0x7ffffff0));

    long logon = add_key("logon", "svc:a", "secret", 6, SESSION);
    show("logon", logon);
    describe("describe logon", logon);
    read_key("read logon", logon, 100);
    show("logon no prefix", add_key("logon", "nocolon", "1", 1, SESSION));
    show("logon empty prefix", add_key("logon", ":x", "1", 1, SESSION));
    show("update logon", keyctl(2, logon, (unsigned long)"new", 3, 0));

    show("security", keyctl(17, k1, 0, 0, 0));
    char label[4] = {9, 9, 9, 9};
    show("security buffer", keyctl(17, k1, (unsigned long)label, sizeof label, 0));
    printf("security text: %d %d\n", label[0], label[1]);
    show("unknown option", keyctl(99, 0, 0, 0, 0));
    show("instantiate", keyctl(12, k1, (unsigned long)"x", 1, 0));
    show("instantiate huge", keyctl(12, k1, 0, 1 << 20, 0));
    show("negate", keyctl(13, k1, 10, 0, 0));
    show("reject zero", keyctl(19, k1, 10, 0, 0));
    show("reject restart", keyctl(19, k1, 10, 512, 0));
    show("reject", keyctl(19, k1, 10, 22, 0));
    struct iovec iov = {"x", 1};
    show("instantiate iov", keyctl(20, k1, (unsigned long)&iov, 1, 0));
    show("instantiate iov many", keyctl(20, k1, (unsigned long)&iov, 1025, 0));
    show("assume negative", keyctl(16, (unsigned long)-1, 0, 0, 0));
    show("assume none", keyctl(16, 0, 0, 0, 0));
    show("assume key", keyctl(16, k1, 0, 0, 0));
    show("pkey query arg", keyctl(24, k1, 1, 0, 0));
    show("restrict nothing", keyctl(29, session, 0, (unsigned long)"x", 0));
    show("move flags", keyctl(30, k1, SESSION, SESSION, 2));
    show("move same", keyctl(30, k1, SESSION, SESSION, 0));
    show("keyring id -12", id_of(-12, 0));
    show("keyring id group", id_of(-6, 0));
    show("keyring id auth", id_of(-7, 0));
    show("keyring id requestor", id_of(-8, 0));
    show("keyring id zero", id_of(0, 0));
    show("keyring id missing", id_of(0x7ffffff0, 0));
    show("join dot", keyctl(1, (unsigned long)".x", 0, 0, 0));
    show("join empty", keyctl(1, (unsigned long)"", 0, 0, 0));
    show("set default", keyctl(14, (unsigned long)-1, 0, 0, 0));
    show("set default group", keyctl(14, 6, 0, 0, 0));
    show("set default bad", keyctl(14, 8, 0, 0, 0));
    show("set default session", keyctl(14, 3, 0, 0, 0));
    show("set default again", keyctl(14, (unsigned long)-1, 0, 0, 0));
    show("set default back", keyctl(14, 0, 0, 0, 0));
    return 0;
}

static int case_keyrings(void) {
    start_session();
    long session = id_of(SESSION, 0);
    long ring = add_key("keyring", "ring", NULL, 0, SESSION);
    long inner = add_key("keyring", "inner", NULL, 0, ring);
    long k1 = add_key("user", "k1", "one", 3, ring);
    long k2 = add_key("user", "k2", "two", 3, inner);
    long known[] = {ring, inner, k1, k2};
    describe("describe ring", ring);
    links("session links", session, known, 4);
    links("ring links", ring, known, 4);
    show("read ring odd", keyctl(11, ring, (unsigned long)known, 3, 0));
    show("read ring length", keyctl(11, ring, 0, 0, 0));
    same("search nested", keyctl(10, SESSION, (unsigned long)"user", (unsigned long)"k2", 0), k2);
    same("request nested", request_key("user", "k2", NULL, 0), k2);
    show("link into itself", keyctl(8, ring, ring, 0, 0));
    show("link cycle", keyctl(8, session, inner, 0, 0));
    show("link", keyctl(8, k2, SESSION, 0, 0));
    links("session after link", session, known, 4);
    show("link again", keyctl(8, k2, SESSION, 0, 0));
    long k2b = add_key("user", "k2", "other", 5, ring);
    same("same name elsewhere is another key", k2b, k2);
    show("link displaces", keyctl(8, k2b, SESSION, 0, 0));
    links("session displaced", session, known, 4);
    show("link into a user key", keyctl(8, k1, k1, 0, 0));
    /* Linux puts a key whose last link goes after an RCU grace period, so
       k1 stays linked elsewhere for what follows. */
    keyctl(8, k1, PROCESS, 0, 0);
    show("unlink", keyctl(9, k1, ring, 0, 0));
    show("unlink again", keyctl(9, k1, ring, 0, 0));
    show("unlink from a user key", keyctl(9, k1, k2, 0, 0));
    show("unlinked is still linked elsewhere", keyctl(6, k1, 0, 0, 0) > 0);

    long ring2 = add_key("keyring", "ring2", NULL, 0, SESSION);
    long k3 = add_key("user", "k3", "three", 5, ring);
    long known2[] = {ring, ring2, k3};
    show("move", keyctl(30, k3, ring, ring2, 0));
    links("ring after move", ring, known2, 3);
    links("ring2 after move", ring2, known2, 3);
    show("move missing", keyctl(30, k3, ring, ring2, 0));
    long k3b = add_key("user", "k3", "again", 5, ring);
    show("move exclusive", keyctl(30, k3b, ring, ring2, 1));
    show("move displaces", keyctl(30, k3b, ring, ring2, 0));
    show("move cycle", keyctl(30, ring, SESSION, inner, 0));

    show("restrict", keyctl(29, ring2, 0, 0, 0));
    show("restrict again", keyctl(29, ring2, 0, 0, 0));
    show("link restricted", keyctl(8, k2, ring2, 0, 0));
    show("add restricted", add_key("user", "r", "1", 1, ring2));
    show("restrict by user type", keyctl(29, ring, (unsigned long)"user", (unsigned long)"x", 0));
    show("restrict by unknown type", keyctl(29, ring, (unsigned long)"zzz", (unsigned long)"x", 0));
    show("restrict type alone", keyctl(29, ring, (unsigned long)"user", 0, 0));
    show("restrict a user key", keyctl(29, k2, 0, 0, 0));

    show("clear", keyctl(7, ring2, 0, 0, 0));
    show("cleared", keyctl(11, ring2, 0, 0, 0));
    show("clear a user key", keyctl(7, k2, 0, 0, 0));

    show("revoke", keyctl(3, k2b, 0, 0, 0));
    read_key("read revoked", k2b, 100);
    describe("describe revoked", k2b);
    show("search revoked", keyctl(10, SESSION, (unsigned long)"user", (unsigned long)"k2", 0));
    show("add over revoked", add_key("user", "k2", "new", 3, SESSION) > 0);
    show("revoke ring", keyctl(3, inner, 0, 0, 0));
    show("revoked ring", keyctl(11, inner, 0, 0, 0));
    show("link into revoked", keyctl(8, k2, inner, 0, 0));

    long gone = add_key("user", "gone", "x", 1, SESSION);
    show("invalidate", keyctl(21, gone, 0, 0, 0));
    sleep(1);
    show("invalidated", keyctl(6, gone, 0, 0, 0));

    long brief = add_key("user", "brief", "x", 1, SESSION);
    show("timeout", keyctl(15, brief, 1, 0, 0));
    long kept = add_key("user", "kept", "x", 1, SESSION);
    show("timeout then none", keyctl(15, kept, 1, 0, 0));
    show("no timeout", keyctl(15, kept, 0, 0, 0));
    long renewed = add_key("user", "renewed", "x", 1, SESSION);
    keyctl(15, renewed, 1, 0, 0);
    add_key("user", "renewed", "y", 1, SESSION);
    sleep(2);
    read_key("read expired", brief, 100);
    describe("describe expired", brief);
    show("search expired", keyctl(10, SESSION, (unsigned long)"user", (unsigned long)"brief", 0));
    show("request expired", request_key("user", "brief", NULL, 0));
    read_key("read kept", kept, 100);
    read_key("read renewed by update", renewed, 100);

    show("setperm bad", keyctl(5, k2, 0x40, 0, 0));
    show("setperm none", keyctl(5, k2, 0, 0, 0));
    describe("describe no permission", k2);
    show("search no permission", keyctl(10, SESSION, (unsigned long)"user", (unsigned long)"k2", 0));
    read_key("read no permission", k2, 100);
    show("chown", keyctl(4, k3b, 1234, 4321, 0));
    describe("describe chowned", k3b);
    show("chown nothing", keyctl(4, k3b, (unsigned long)-1, (unsigned long)-1, 0));
    show("setperm view only", keyctl(5, k3b, 0x01000000, 0, 0));
    describe("describe view only", k3b);
    read_key("read possessed", k3b, 100);

    long persistent = keyctl(22, (unsigned long)-1, SESSION, 0, 0);
    show("persistent", persistent);
    describe("describe persistent", persistent);
    same("persistent again", keyctl(22, (unsigned long)-1, SESSION, 0, 0), persistent);
    describe("describe other persistent", keyctl(22, 1234, SESSION, 0, 0));
    show("persistent into a user key", keyctl(22, (unsigned long)-1, k3b, 0, 0));
    return 0;
}

static void *thread_ids(void *arg) {
    long *ids = arg;
    ids[0] = id_of(THREAD, 0);
    ids[1] = id_of(PROCESS, 0);
    ids[2] = id_of(SESSION, 0);
    ids[3] = id_of(THREAD, 1);
    return NULL;
}

static int case_threads(void) {
    start_session();
    long session = id_of(SESSION, 0);
    show("thread missing", id_of(THREAD, 0));
    show("process missing", id_of(PROCESS, 0));
    long thread = id_of(THREAD, 1);
    long process = id_of(PROCESS, 1);
    show("thread", thread);
    show("process", process);
    describe("describe thread", thread);
    describe("describe process", process);
    same("thread again", id_of(THREAD, 0), thread);
    same("session", id_of(SESSION, 1), session);

    long ids[4];
    pthread_t t;
    pthread_create(&t, NULL, thread_ids, ids);
    pthread_join(t, NULL);
    printf("new thread's thread keyring: %s\n", ids[0] > 0 && ids[0] != thread ? "its own" : "?");
    same("new thread's process keyring", ids[1], process);
    same("new thread's session keyring", ids[2], session);

    pid_t child = fork();
    if (child == 0) {
        show("child thread", id_of(THREAD, 0));
        show("child process", id_of(PROCESS, 0));
        same("child session", id_of(SESSION, 0), session);
        long own = id_of(PROCESS, 1);
        printf("child's process keyring: %s\n", own > 0 && own != process ? "its own" : "?");
        _exit(0);
    }
    waitpid(child, NULL, 0);

    long user = id_of(USER, 0);
    long user_session = id_of(USER_SESSION, 0);
    describe("describe user", user);
    describe("describe user session", user_session);
    long known[] = {user};
    links("user session links", user_session, known, 1);

    long named = keyctl(1, (unsigned long)"keys-named", 0, 0, 0);
    show("join named", named);
    describe("describe named", named);
    show("join named again", keyctl(1, (unsigned long)"keys-named", 0, 0, 0));
    start_session();
    same("join named from elsewhere", keyctl(1, (unsigned long)"keys-named", 0, 0, 0), named);
    keyctl(5, named, 0x3f0b0000, 0, 0);
    start_session();
    same("join named searchable", keyctl(1, (unsigned long)"keys-named", 0, 0, 0), named);

    start_session();
    session = id_of(SESSION, 0);
    id_of(THREAD, 1);
    id_of(PROCESS, 1);
    char arg[32];
    snprintf(arg, sizeof arg, "%ld", session);
    child = fork();
    if (child == 0) {
        char *args[] = {"keys", "keys-exec-child", arg, NULL};
        execv(self, args);
        _exit(1);
    }
    int status;
    waitpid(child, &status, 0);
    return 0;
}

static int case_exec_child(const char *session) {
    show("exec thread", id_of(THREAD, 0));
    show("exec process", id_of(PROCESS, 0));
    same("exec session", id_of(SESSION, 0), atol(session));
    return 0;
}

static void *sleeper(void *arg) {
    (void)arg;
    for (;;) pause();
}

static int case_parent(void) {
    start_session();
    pid_t middle = fork();
    if (middle == 0) {
        start_session();
        long before = id_of(SESSION, 0);
        int pipefd[2];
        pipe(pipefd);
        pid_t child = fork();
        if (child == 0) {
            long own = keyctl(1, 0, 0, 0, 0);
            show("to parent", keyctl(18, 0, 0, 0, 0));
            show("to parent again", keyctl(18, 0, 0, 0, 0));
            write(pipefd[1], &own, sizeof own);
            _exit(0);
        }
        long own;
        read(pipefd[0], &own, sizeof own);
        waitpid(child, NULL, 0);
        long after = id_of(SESSION, 0);
        printf("parent's session: %s\n",
               after == own ? "the child's" : after == before ? "unchanged" : "?");
        _exit(0);
    }
    waitpid(middle, NULL, 0);

    /* A parent with two threads keeps its own. */
    middle = fork();
    if (middle == 0) {
        start_session();
        long before = id_of(SESSION, 0);
        long ids[4];
        pthread_t t;
        pthread_create(&t, NULL, sleeper, ids);
        pid_t child = fork();
        if (child == 0) {
            keyctl(1, 0, 0, 0, 0);
            show("to threaded parent", keyctl(18, 0, 0, 0, 0));
            _exit(0);
        }
        waitpid(child, NULL, 0);
        same("threaded parent's session", id_of(SESSION, 0), before);
        _exit(0);
    }
    waitpid(middle, NULL, 0);

    /* A child that took other IDs may not. */
    middle = fork();
    if (middle == 0) {
        start_session();
        pid_t child = fork();
        if (child == 0) {
            setresgid(65534, 65534, 65534);
            setresuid(65534, 65534, 65534);
            keyctl(1, 0, 0, 0, 0);
            show("to parent of other IDs", keyctl(18, 0, 0, 0, 0));
            _exit(0);
        }
        waitpid(child, NULL, 0);
        _exit(0);
    }
    waitpid(middle, NULL, 0);
    return 0;
}

static int case_permissions(void) {
    start_session();
    long root_key = add_key("user", "rootkey", "root", 4, SESSION);
    long ring = add_key("keyring", "rootring", NULL, 0, SESSION);
    long hidden = add_key("user", "hidden", "data", 4, ring);
    /* Kept by the process keyring, which the child does not have. */
    keyctl(8, ring, PROCESS, 0, 0);
    keyctl(9, ring, SESSION, 0, 0);
    pid_t child = fork();
    if (child == 0) {
        setresgid(65534, 65534, 65534);
        setresuid(65534, 65534, 65534);
        describe("describe possessed", root_key);
        read_key("read possessed", root_key, 100);
        show("update possessed", keyctl(2, root_key, (unsigned long)"x", 1, 0));
        show("setperm not owner", keyctl(5, root_key, 0x3f3f0000, 0, 0));
        show("chown", keyctl(4, root_key, 65534, (unsigned long)-1, 0));
        show("chown group", keyctl(4, root_key, (unsigned long)-1, 65534, 0));
        show("describe unreachable", keyctl(6, ring, 0, 0, 0));
        show("describe unreachable key", keyctl(6, hidden, 0, 0, 0));
        read_key("read unreachable", hidden, 100);
        show("invalidate unreachable", keyctl(21, hidden, 0, 0, 0));
        show("persistent of another", keyctl(22, 0, SESSION, 0, 0));
        show("persistent", keyctl(22, (unsigned long)-1, SESSION, 0, 0) > 0);

        start_session();
        long session = id_of(SESSION, 0);
        describe("describe own session", session);
        describe("describe user keyring", id_of(USER, 0));
        long count = 0, r;
        char payload[100];
        memset(payload, 'p', sizeof payload);
        for (;;) {
            char name[24];
            snprintf(name, sizeof name, "q%ld", count);
            r = add_key("user", name, payload, sizeof payload, SESSION);
            if (r < 0) break;
            count++;
        }
        printf("quota: %ld keys, then %ld\n", count, r);
        show("update past quota", keyctl(2, session, (unsigned long)"x", 1, 0));
        show("clear", keyctl(7, SESSION, 0, 0, 0));
        _exit(0);
    }
    waitpid(child, NULL, 0);

    /* The quota of keys, by a user no other case is (Linux gives back what
       a key took only when its collector frees it, a little later). */
    child = fork();
    if (child == 0) {
        setresgid(65533, 65533, 65533);
        setresuid(65533, 65533, 65533);
        start_session();
        long count = 0, r;
        for (;;) {
            char name[24];
            snprintf(name, sizeof name, "q%ld", count);
            r = add_key("user", name, "1", 1, SESSION);
            if (r < 0) break;
            count++;
        }
        printf("quota of keys: %ld keys, then %ld\n", count, r);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    return 0;
}

/* keys-copy-out: keyctl's READ, DESCRIBE and CAPABILITIES into a buffer
   that runs into an unmapped page. Linux copies each with copy_to_user
   (CAPABILITIES then clears the rest with clear_user), so the bytes before
   the page are written and the call is EFAULT. Each row prints the bytes
   before the page, aa where nothing was written, or for CAPABILITIES how
   many were written. */
static void edge_row(const char *label, long r, const unsigned char *at, int n) {
    printf("%s: %ld", label, r);
    printf(" ");
    for (int i = 0; i < n; i++) printf("%02x", at[i]);
    printf("\n");
}
static int case_copy_out(void) {
    start_session();
    long page = sysconf(_SC_PAGESIZE);
    unsigned char *two =
        mmap(NULL, 2 * (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two + page, (size_t)page)) return 80;
    unsigned char *edge = two + page;
    long id = add_key("user", "copy", "0123456789abcdef", 16, SESSION);
    show("add", id);
    memset(edge - 16, 0xaa, 16);
    edge_row("read", keyctl(11, id, (unsigned long)(edge - 8), 16, 0), edge - 8, 8);
    char whole[128];
    long len = keyctl(6, id, (unsigned long)whole, sizeof whole, 0);
    memset(edge - 16, 0xaa, 16);
    long r = keyctl(6, id, (unsigned long)(edge - 10), sizeof whole, 0);
    printf("describe: %ld whole=%ld start=%d", r, len, !memcmp(edge - 10, whole, 10));
    printf("\n");
    /* The capabilities themselves follow the kernel's configuration, so
       only how many of their bytes were written shows, and the zeros after
       them: over 0xaa and over 0x55, so that a written byte shows whatever
       its value. */
    unsigned char caps[2] = {0, 0};
    long size = keyctl(31, (unsigned long)caps, sizeof caps, 0, 0);
    for (int n = 4; n >= 1; n -= 3) {
        unsigned char first[4];
        memset(edge - 16, 0xaa, 16);
        r = keyctl(31, (unsigned long)(edge - n), 8, 0, 0);
        memcpy(first, edge - n, (size_t)n);
        memset(edge - 16, 0x55, 16);
        keyctl(31, (unsigned long)(edge - n), 8, 0, 0);
        int written = 0;
        while (written < n && (first[written] != 0xaa || edge[written - n] != 0x55)) written++;
        int same = written >= 2 ? !memcmp(first, caps, 2) : written == 1 ? first[0] == caps[0] : 1;
        int zeros = 1;
        for (int i = 2; i < written; i++) zeros &= first[i] == 0;
        printf("capabilities-%d: %ld size=%ld written=%d same=%d zeros=%d\n", n, r, size, written, same,
               zeros);
    }
    return 0;
}

/* The keys-sysctl case: /proc/sys/kernel/keys and /proc/key-users. The
   files' modes, owners and values (the machine's defaults, which no case
   changes), a write of the value a file has and of values out of its
   bounds, which change nothing. A user of its own, which no other case
   is, may not open them to write; it makes a session keyring and keys of
   each kind, and /proc/key-users shows its line (the machine's other
   users' lines differ from machine to machine). */
static const char *const KEY_SYSCTLS[] = {"gc_delay", "maxbytes", "maxkeys",
                                          "persistent_keyring_expiry", "root_maxbytes",
                                          "root_maxkeys"};
#define KS_USER 45678
static long ks_write(const char *name, const char *text) {
    char path[96];
    snprintf(path, sizeof path, "/proc/sys/kernel/keys/%s", name);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    long r = write(fd, text, strlen(text));
    r = r < 0 ? -errno : r;
    close(fd);
    return r;
}
static void ks_show(const char *label) {
    printf("%s:", label);
    for (unsigned i = 0; i < sizeof KEY_SYSCTLS / sizeof *KEY_SYSCTLS; i++) {
        char path[96], text[64] = {0};
        snprintf(path, sizeof path, "/proc/sys/kernel/keys/%s", KEY_SYSCTLS[i]);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        long n = fd < 0 ? -errno : read(fd, text, sizeof text - 1);
        if (fd >= 0) close(fd);
        if (n > 0 && text[n - 1] == '\n') text[n - 1] = 0;
        printf(" %s=%s", KEY_SYSCTLS[i], n > 0 ? text : "?");
    }
    printf("\n");
}
static void ks_stat(const char *path) {
    struct stat st;
    int r = stat(path, &st) ? -errno : 0;
    printf("%s: stat=%d mode=%o uid=%u gid=%u\n", path, r, (unsigned)st.st_mode, (unsigned)st.st_uid,
           (unsigned)st.st_gid);
}
/* The line of /proc/key-users for KS_USER, or that there is none. */
static void ks_line(const char *label) {
    static char text[65536];
    int fd = open("/proc/key-users", O_RDONLY | O_CLOEXEC);
    long n = 0, r;
    while (fd >= 0 && (r = read(fd, text + n, sizeof text - 1 - n)) > 0) n += r;
    if (fd >= 0) close(fd);
    text[n] = 0;
    char want[16];
    snprintf(want, sizeof want, "%d:", KS_USER);
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        while (*line == ' ') line++;
        if (!strncmp(line, want, strlen(want))) {
            printf("%s: [%s]\n", label, line);
            return;
        }
    }
    printf("%s: none (open=%d)\n", label, fd < 0 ? -errno : 0);
}
static int case_sysctl(void) {
    ks_stat("/proc/sys/kernel/keys");
    ks_stat("/proc/sys/kernel/keys/maxkeys");
    ks_stat("/proc/key-users");
    ks_show("first");
    char same[64] = {0};
    int fd = open("/proc/sys/kernel/keys/maxkeys", O_RDONLY | O_CLOEXEC);
    long n = fd < 0 ? -errno : read(fd, same, sizeof same - 1);
    if (fd >= 0) close(fd);
    printf("root: same=%d", n > 0 && ks_write("maxkeys", same) == n);
    printf(" zero=%ld negative=%ld past=%ld", ks_write("maxkeys", "0"),
           ks_write("gc_delay", "-1"), ks_write("root_maxbytes", "2147483648"));
    printf(" text=%ld\n", ks_write("persistent_keyring_expiry", "x"));
    ks_show("after");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgroups(0, NULL) || setresgid(KS_USER, KS_USER, KS_USER) ||
            setresuid(KS_USER, KS_USER, KS_USER))
            _exit(2);
        printf("user: write=%ld\n", ks_write("maxkeys", same));
        ks_line("before");
        start_session();
        ks_line("session");
        show("user key", add_key("user", "a", "xyz", 3, SESSION));
        show("logon key", add_key("logon", "s:b", "pq", 2, SESSION));
        show("keyring", add_key("keyring", "ring", NULL, 0, SESSION));
        ks_line("keys");
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    printf("child=%d\n", status);
    return 0;
}

/* keys-proc: /proc/keys as root and as nobody. Serial numbers differ from
   run to run, so each row names a key this case made, says whether its
   line was found, and prints the line after the serial; usage is left out
   for the session keyring, whose count follows the credentials that hold
   it. The keys' times left are picked to stay in one unit of the line. */
#define PK_COUNT 9
static const char *const PK_LABELS[PK_COUNT] = {"session", "user", "logon",  "days", "revoked",
                                                "expired", "ring",  "other", "hidden"};
static void pk_show(const char *who, const long *keys) {
    static char text[1 << 20];
    int fd = open("/proc/keys", O_RDONLY | O_CLOEXEC);
    long n = 0, r;
    while (fd >= 0 && (r = read(fd, text + n, sizeof text - 1 - n)) > 0) n += r;
    if (fd >= 0) close(fd);
    text[n] = 0;
    printf("%s: open=%d\n", who, fd < 0 ? -errno : 0);
    const char *lines[PK_COUNT] = {0};
    unsigned long last = 0;
    int ordered = 1;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned long serial = strtoul(line, NULL, 16);
        if (serial <= last) ordered = 0;
        last = serial;
        for (int k = 0; k < PK_COUNT; k++)
            if (keys[k] > 0 && (unsigned long)keys[k] == serial) lines[k] = line;
    }
    printf("%s: ordered=%d\n", who, ordered);
    for (int k = 0; k < PK_COUNT; k++) {
        const char *line = lines[k];
        if (!line || strlen(line) < 24)
            printf("%s %s: none\n", who, PK_LABELS[k]);
        else if (k == 0)
            printf("%s %s: [%.7s] [%s]\n", who, PK_LABELS[k], line + 9, line + 23);
        else
            printf("%s %s: [%s]\n", who, PK_LABELS[k], line + 9);
    }
}
static int case_proc(void) {
    start_session();
    long keys[PK_COUNT];
    keys[0] = id_of(SESSION, 0);
    keys[1] = add_key("user", "pk-user", "xyz", 3, SESSION);
    keys[2] = add_key("logon", "pk:logon", "pq", 2, SESSION);
    keys[3] = add_key("user", "pk-days", "d", 1, SESSION);
    keys[4] = add_key("user", "pk-revoked", "rr", 2, SESSION);
    keys[5] = add_key("user", "pk-expired", "e", 1, SESSION);
    keys[6] = add_key("keyring", "pk-ring", NULL, 0, SESSION);
    keys[7] = add_key("user", "pk-other", "oo", 2, keys[6]);
    keys[8] = add_key("user", "pk-hidden", "h", 1, keys[6]);
    show("timeout", keyctl(15, keys[1], 90, 0, 0));
    show("timeout days", keyctl(15, keys[3], 3 * 86400, 0, 0));
    show("timeout expired", keyctl(15, keys[5], 1, 0, 0));
    show("revoke", keyctl(3, keys[4], 0, 0, 0));
    show("setperm other", keyctl(5, keys[7], 0x3f010001, 0, 0));
    show("setperm logon", keyctl(5, keys[2], 0x3f010001, 0, 0));
    /* Kept by the process keyring, which the child does not have. */
    show("link", keyctl(8, keys[6], PROCESS, 0, 0));
    show("unlink", keyctl(9, keys[6], SESSION, 0, 0));
    sleep(2);
    pk_show("root", keys);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) ||
            setresuid(65534, 65534, 65534))
            _exit(2);
        pk_show("nobody", keys);
        start_session();
        long own[PK_COUNT] = {0};
        own[0] = id_of(SESSION, 0);
        own[1] = add_key("user", "pk-own", "abcd", 4, SESSION);
        pk_show("nobody own", own);
        pk_show("nobody root's", keys);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    printf("child=%d\n", status);
    return 0;
}

/* keys-proc-threads: the session keyring's usage in /proc/keys counts the
   credentials that hold it. Threads share their maker's until one changes
   its own (setuid or a capability prctl that sets something does; a
   setresuid that changes nothing or a prctl that only reads does not),
   and a thread with a thread keyring gives each thread it makes
   credentials of their own. No step frees credentials, whose
   keys Linux lets go of only after an RCU grace period. */
struct pt_worker {
    int command[2], done[2];
    pthread_t thread;
};
static struct pt_worker pt_workers[4];
static long pt_session;
static void *pt_work(void *arg);
static void pt_start(struct pt_worker *w) {
    if (pipe(w->command) || pipe(w->done) || pthread_create(&w->thread, NULL, pt_work, w)) {
        printf("start failed\n");
        exit(1);
    }
}
static void *pt_work(void *arg) {
    struct pt_worker *w = arg;
    char c;
    while (read(w->command[0], &c, 1) == 1 && c != 'q') {
        long r = 0;
        if (c == 'n')
            /* setresuid that changes nothing is a no-op. The raw calls
               change only this thread; glibc's wrappers change all. */
            r = e(syscall(SYS_setresuid, -1, -1, -1));
        else if (c == 's')
            /* setuid commits credentials even when the ID stays. */
            r = e(syscall(SYS_setuid, getuid()));
        else if (c == 't')
            r = id_of(THREAD, 1) > 0 ? 0 : -1;
        else if (c == 'c')
            pt_start(&pt_workers[2]);
        else if (c == 'i')
            /* PR_CAP_AMBIENT_IS_SET only reads. */
            r = e(prctl(47, 1, 0, 0, 0)) < 0 ? -1 : 0;
        else if (c == 'k')
            /* PR_SET_KEEPCAPS commits credentials. */
            r = e(prctl(8, 0, 0, 0, 0));
        if (write(w->done[1], r ? "e" : "o", 1) != 1) break;
    }
    return NULL;
}
static void pt_ask(const char *label, struct pt_worker *w, char command) {
    char c = 0;
    if (write(w->command[1], &command, 1) != 1 || read(w->done[0], &c, 1) != 1) c = 'x';
    printf("%s: %s\n", label, c == 'o' ? "ok" : "failed");
}
/* The session keyring's usage, or -1 if /proc/keys does not list it. */
static long pt_count(void) {
    static char text[1 << 20];
    int fd = open("/proc/keys", O_RDONLY | O_CLOEXEC);
    long n = 0, r;
    while (fd >= 0 && (r = read(fd, text + n, sizeof text - 1 - n)) > 0) n += r;
    if (fd >= 0) close(fd);
    text[n] = 0;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n"))
        if (strtoul(line, NULL, 16) == (unsigned long)pt_session && strlen(line) > 22)
            return strtol(line + 17, NULL, 10);
    return -1;
}
static void pt_usage(const char *label) {
    long usage = pt_count();
    if (usage < 0)
        printf("%s: none\n", label);
    else
        printf("%s: usage %5ld\n", label, usage);
}
/* After a step that frees credentials: Linux lets go of their keys only
   after an RCU grace period, so wait up to three seconds for the usage to
   come down to what the credentials still alive hold. */
static void pt_settled(const char *label, long want) {
    for (int k = 0; k < 300 && pt_count() != want; k++) usleep(10000);
    pt_usage(label);
}
static int case_proc_threads(void) {
    start_session();
    pt_session = id_of(SESSION, 0);
    pt_usage("alone");
    pt_start(&pt_workers[0]);
    pt_start(&pt_workers[1]);
    pt_usage("two threads");
    pt_ask("a setresuid no-op", &pt_workers[0], 'n');
    pt_usage("a shares");
    pt_ask("a setuid", &pt_workers[0], 's');
    pt_usage("a own");
    pt_ask("b thread keyring", &pt_workers[1], 't');
    pt_usage("b own");
    pt_ask("b makes c", &pt_workers[1], 'c');
    pt_usage("c own");
    pt_start(&pt_workers[3]);
    pt_usage("d shares");
    pt_ask("d ambient is set", &pt_workers[3], 'i');
    pt_usage("d reads");
    pt_ask("d keepcaps", &pt_workers[3], 'k');
    pt_usage("d own");
    for (int k = 3; k >= 0; k--) {
        if (write(pt_workers[k].command[1], "q", 1) != 1) return 1;
        pthread_join(pt_workers[k].thread, NULL);
    }
    return 0;
}

/* keys-proc-files: an open file keeps the credentials that opened it, and
   with them their keyrings, until its last close: a setuid while it is
   open leaves the old ones counted, a copy of its descriptor shares them,
   and a file opened after the change holds the new ones. */
static int case_proc_files(void) {
    start_session();
    pt_session = id_of(SESSION, 0);
    pt_usage("alone");
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int copy = fd < 0 ? -1 : fcntl(fd, F_DUPFD_CLOEXEC, 0);
    printf("open and dup: %s\n", copy >= 0 ? "ok" : "failed");
    pt_usage("open");
    /* setuid commits credentials even when the ID stays. */
    printf("setuid: %s\n", e(syscall(SYS_setuid, getuid())) ? "failed" : "ok");
    pt_usage("after setuid");
    int later = open("/dev/null", O_RDONLY | O_CLOEXEC);
    printf("open again: %s\n", later >= 0 ? "ok" : "failed");
    pt_usage("opened again");
    close(fd);
    pt_usage("first closed");
    close(copy);
    pt_settled("copy closed", 1);
    close(later);
    pt_settled("all closed", 1);
    return 0;
}

/* keys-proc-holders: what else keeps the credentials that opened a file
   once its descriptor is closed: a mapping of it until its last page goes,
   in a forked child too, a mapping of an io_uring ring, of a BPF map and
   of a perf event's buffer, an io_uring request that waits, an aio context
   and its polls, a registered personality and what it opens, an AF_UNIX
   socket's record of its peer, a trace, and a running program, which the
   credentials from before its exec opened. Each row that ends one comes back to what the
   credentials left hold. */
static void ph_change(void) {
    /* setuid commits credentials even when the ID stays. */
    if (e(syscall(SYS_setuid, getuid()))) printf("setuid failed\n");
}
static void *ph_map(int fd, int flags) {
    void *at = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, flags, fd, 0);
    if (at == MAP_FAILED) {
        printf("mmap failed\n");
        exit(1);
    }
    return at;
}
static void ph_mapping(const char *label, int flags) {
    printf("%s\n", label);
    int fd = (int)syscall(SYS_memfd_create, "m", 1);
    if (fd < 0 || ftruncate(fd, 4 * 4096)) printf("memfd failed\n");
    char *at = ph_map(fd, flags);
    ph_change();
    close(fd);
    pt_settled("closed", 2);
    munmap(at + 4096, 4096);
    munmap(at, 4096);
    pt_settled("two pages left", 2);
    char *to = mremap(at + 2 * 4096, 2 * 4096, 2 * 4096, MREMAP_MAYMOVE | MREMAP_FIXED, at);
    printf("moved: %s\n", to == at ? "ok" : "failed");
    pt_settled("after the move", 2);
    munmap(at, 2 * 4096);
    pt_settled("unmapped", 1);
}
static void ph_fork(void) {
    printf("a forked child\n");
    int hold[2];
    int fd = (int)syscall(SYS_memfd_create, "m", 1);
    if (fd < 0 || ftruncate(fd, 4 * 4096)) printf("memfd failed\n");
    void *at = ph_map(fd, MAP_SHARED);
    ph_change();
    close(fd);
    /* The pipe is made with the credentials the caller still has. */
    if (pipe2(hold, O_CLOEXEC)) return;
    pid_t child = fork();
    if (!child) {
        char c;
        start_session();
        close(hold[1]);
        _exit(read(hold[0], &c, 1) != 0);
    }
    close(hold[0]);
    munmap(at, 4 * 4096);
    pt_settled("only the child maps it", 2);
    close(hold[1]);
    waitpid(child, NULL, 0);
    pt_settled("the child is gone", 1);
}
/* A shared mapping of `size` bytes of `fd`, whose file maps itself. */
static void ph_special(const char *label, int fd, size_t size) {
    printf("%s\n", label);
    int both = PROT_READ | PROT_WRITE;
    void *at = fd < 0 ? MAP_FAILED : mmap(NULL, size, both, MAP_SHARED, fd, 0);
    if (at == MAP_FAILED) {
        printf("%s: errno %d\n", fd < 0 ? "not made" : "not mapped", errno);
        return;
    }
    ph_change();
    pt_settled("mapped", 2);
    close(fd);
    pt_settled("closed", 2);
    munmap(at, size);
    pt_settled("unmapped", 1);
}
/* An array map of one page with BPF_F_MMAPABLE. */
static int ph_bpf_map(void) {
    unsigned attr[32] = {2, 4, 4096, 1, 1U << 10};
    return (int)syscall(SYS_bpf, 0, attr, sizeof attr);
}
/* PERF_COUNT_SW_DUMMY of the caller: type 1, the attribute's first size,
   configuration 9. */
static int ph_perf_event(void) {
    unsigned attr[16] = {1, 64, 9};
    long caller = 0, any = -1;
    return (int)syscall(SYS_perf_event_open, attr, caller, any, any, 0);
}
struct ph_ring {
    int fd;
    char *rings, *sqes;
    unsigned params[30];
};
static int ph_ring_make(struct ph_ring *r) {
    memset(r, 0, sizeof *r);
    r->fd = (int)syscall(425, 4, r->params);
    if (r->fd < 0) {
        printf("io_uring_setup failed\n");
        return -1;
    }
    r->rings = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0x10000000);
    return r->rings == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}
/* Submits one entry: its opcode, descriptor, address, length and, for a
   poll, events. `params` has the offsets of the queue's fields from word
   10. */
static void ph_submit(struct ph_ring *r, int op, int fd, void *addr, unsigned len, unsigned events,
                      unsigned wait) {
    unsigned *tail = (unsigned *)(r->rings + r->params[11]);
    unsigned *array = (unsigned *)(r->rings + r->params[16]);
    unsigned slot = *tail & 3;
    char *sqe = r->sqes + slot * 64;
    memset(sqe, 0, 64);
    sqe[0] = (char)op;
    memcpy(sqe + 4, &fd, 4);
    memcpy(sqe + 16, &addr, 8);
    memcpy(sqe + 24, &len, 4);
    memcpy(sqe + 28, &events, 4);
    uint64_t user = op == 14 ? 2 : 1;
    memcpy(sqe + 32, &user, 8);
    array[slot] = slot;
    __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
    long r1 = syscall(426, r->fd, 1, wait, wait ? 1 : 0, NULL, 0);
    if (r1 != 1) printf("enter: %ld\n", e(r1));
}
static void ph_request(const char *label, int op) {
    printf("%s\n", label);
    struct ph_ring r;
    char data[8];
    if (ph_ring_make(&r)) return;
    ph_change();
    pt_settled("ring made", 2);
    /* A datagram socket that receives nothing, or an eventfd of 0. */
    int fd = op == 27 ? (int)syscall(SYS_socket, 1, 2, 0) : (int)syscall(SYS_eventfd2, 0, 0);
    ph_submit(&r, op, fd, op == 6 ? NULL : data, op == 6 ? 0 : 8, op == 6 ? 1 : 0, 0);
    ph_change();
    close(fd);
    pt_settled("waits, closed", 3);
    /* IORING_OP_ASYNC_CANCEL of the request. */
    ph_submit(&r, 14, -1, (void *)1, 0, 0, 1);
    pt_settled("cancelled", 2);
    close(r.fd);
    pt_settled("ring closed, mapped", 2);
    munmap(r.rings, 4096);
    munmap(r.sqes, 4096);
    pt_settled("ring unmapped", 1);
}
static void ph_aio(void) {
    printf("aio\n");
    unsigned long context = 0;
    printf("io_setup: %ld\n", e(syscall(SYS_io_setup, 4, &context)));
    ph_change();
    pt_settled("context made", 2);
    int fd = (int)syscall(SYS_eventfd2, 0, 0);
    /* IOCB_CMD_POLL of the eventfd for POLLIN. */
    uint64_t iocb[8] = {0};
    iocb[2] = 5 | (uint64_t)(unsigned)fd << 32;
    iocb[3] = 1;
    void *list = iocb;
    printf("io_submit: %ld\n", e(syscall(SYS_io_submit, context, 1, &list)));
    ph_change();
    close(fd);
    pt_settled("poll waits, closed", 3);
    printf("io_destroy: %ld\n", e(syscall(SYS_io_destroy, context)));
    pt_settled("destroyed", 1);
}
/* A personality, and a socket that a request makes with it. */
static void ph_personality(void) {
    printf("a personality\n");
    struct ph_ring r;
    if (ph_ring_make(&r)) return;
    ph_change();
    /* IORING_REGISTER_PERSONALITY. */
    long id = syscall(427, r.fd, 9, NULL, 0);
    printf("register: %ld\n", e(id));
    ph_change();
    pt_settled("registered", 3);
    /* IORING_OP_SOCKET, an AF_UNIX stream socket. */
    uint64_t stream = 1;
    uint16_t lent = (uint16_t)id;
    memcpy(r.sqes + 8, &stream, 8);
    memcpy(r.sqes + 42, &lent, 2);
    r.sqes[0] = 45;
    r.sqes[4] = 1;
    *(unsigned *)(r.rings + r.params[16]) = 0;
    __atomic_store_n((unsigned *)(r.rings + r.params[11]), 1, __ATOMIC_RELEASE);
    long entered = syscall(426, r.fd, 1, 1, 1, NULL, 0);
    int fd;
    memcpy(&fd, r.rings + r.params[25] + 8, 4);
    printf("enter: %ld, a socket: %d\n", e(entered), fd > 2);
    /* IORING_UNREGISTER_PERSONALITY. */
    printf("unregister: %ld\n", e(syscall(427, r.fd, 10, NULL, id)));
    pt_settled("the socket has it", 3);
    close(fd);
    pt_settled("socket closed", 2);
    munmap(r.rings, 4096);
    munmap(r.sqes, 4096);
    printf("register: %ld\n", e(syscall(427, r.fd, 9, NULL, 0)));
    ph_change();
    pt_settled("registered again", 3);
    close(r.fd);
    pt_settled("ring closed", 1);
}
static void ph_peer(void) {
    printf("a socket's peer\n");
    /* A name the kernel gives (autobind). */
    unsigned char name[110] = {1};
    unsigned len = sizeof name;
    int listener = (int)syscall(SYS_socket, 1, 1, 0);
    int client = (int)syscall(SYS_socket, 1, 1, 0);
    long bound = e(syscall(SYS_bind, listener, name, 2));
    printf("bind: %ld, name: %ld\n", bound, e(syscall(SYS_getsockname, listener, name, &len)));
    ph_change();
    printf("listen: %ld\n", e(syscall(SYS_listen, listener, 1)));
    ph_change();
    pt_settled("listens", 3);
    printf("listen: %ld\n", e(syscall(SYS_listen, listener, 1)));
    pt_settled("listens again", 2);
    ph_change();
    printf("connect: %ld\n", e(syscall(SYS_connect, client, name, len)));
    ph_change();
    pt_settled("connected", 4);
    int accepted = (int)syscall(SYS_accept, listener, NULL, NULL);
    printf("accept: %d\n", accepted > 2);
    ph_change();
    pt_settled("accepted", 5);
    close(listener);
    pt_settled("listener closed", 5);
    close(accepted);
    pt_settled("accepted closed", 4);
    close(client);
    pt_settled("client closed", 1);
}
/* A tracer's credentials, which a seize begins with, and a tracee's own,
   which PTRACE_TRACEME does. The child then has a session of its own. */
static void ph_trace(const char *label, int itself) {
    printf("%s\n", label);
    int told[2];
    char c;
    if (pipe2(told, O_CLOEXEC)) return;
    pid_t child = fork();
    if (!child) {
        /* PTRACE_TRACEME is 0. */
        long r = itself ? e(syscall(SYS_ptrace, 0, 0, 0, 0)) : 0;
        start_session();
        c = r ? 'e' : 'o';
        if (write(told[1], &c, 1) != 1) _exit(1);
        for (;;) pause();
    }
    c = 0;
    if (read(told[0], &c, 1) != 1) printf("read failed\n");
    close(told[0]);
    close(told[1]);
    printf("child: %c\n", c ? c : '-');
    pt_settled("another session", itself ? 2 : 1);
    if (!itself) {
        /* PTRACE_SEIZE. */
        printf("seize: %ld\n", e(syscall(SYS_ptrace, 0x4206, child, 0, 0)));
        ph_change();
        pt_settled("seized", 2);
    }
    int status = 0;
    kill(child, SIGKILL);
    while (waitpid(child, &status, 0) == child && WIFSTOPPED(status)) continue;
    printf("killed: %d\n", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
    pt_settled("the child is gone", 1);
}
static int case_proc_holders(void) {
    start_session();
    pt_session = id_of(SESSION, 0);
    pt_usage("alone");
    ph_mapping("a shared mapping", MAP_SHARED);
    ph_mapping("a private mapping", MAP_PRIVATE);
    ph_fork();
    ph_special("a BPF map's mapping", ph_bpf_map(), 4096);
    /* The user page and one page of data. */
    ph_special("a perf event's buffer", ph_perf_event(), 2 * 4096);
    ph_request("an io_uring poll", 6);
    ph_request("an io_uring read", 22);
    ph_request("an io_uring recv", 27);
    ph_aio();
    ph_personality();
    ph_peer();
    ph_trace("a tracer", 0);
    ph_trace("a tracee", 1);
    printf("a program\n");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        char serial[16];
        snprintf(serial, sizeof serial, "%ld", pt_session);
        execl(self, self, "keys-holders-child", self, serial, NULL);
        _exit(9);
    }
    waitpid(child, NULL, 0);
    pt_settled("the program ended", 1);
    return 0;
}
/* The caller still holds the session keyring too. */
static int case_holders_child(const char *serial) {
    pt_session = strtol(serial, NULL, 10);
    pt_settled("after exec", 3);
    ph_change();
    pt_settled("credentials changed", 3);
    return 0;
}

/* keys-proc-memory: the files the kernel makes for memory that a program
   shares, which keep the credentials they were made with as an opened file
   does. Each step is followed by new credentials, and its usage counts
   those that something still holds. */
#define HUGE_PAGE (2ul << 20)
static void pm_step(const char *label, long want) {
    ph_change();
    pt_settled(label, want);
}
static void *pm_map(size_t size, int flags, int fd) {
    void *at = mmap(NULL, size, PROT_READ | PROT_WRITE, flags, fd, 0);
    if (at == MAP_FAILED) printf("mmap: errno %d\n", errno);
    return at;
}
static void pm_anonymous(void) {
    printf("shared anonymous memory\n");
    char *at = pm_map(4 * 4096, MAP_SHARED | MAP_ANONYMOUS, -1);
    if (at == MAP_FAILED) return;
    pm_step("mapped", 2);
    /* A child without the session keeps the memory. */
    int hold[2];
    if (pipe2(hold, O_CLOEXEC)) return;
    ph_change();
    pid_t child = fork();
    if (!child) {
        char c;
        start_session();
        close(hold[1]);
        _exit(read(hold[0], &c, 1) != 0);
    }
    pt_settled("a child has it too", 3);
    munmap(at, 3 * 4096);
    pt_settled("one page left", 3);
    munmap(at + 3 * 4096, 4096);
    pt_settled("only the child maps it", 3);
    close(hold[0]);
    close(hold[1]);
    waitpid(child, NULL, 0);
    pt_settled("the child is gone", 1);
}
/* An open of the memory through its link has its opener's credentials, and
   not those the memory was made with. */
static void pm_link(void) {
    printf("shared anonymous memory's link\n");
    void *at = pm_map(4096, MAP_SHARED | MAP_ANONYMOUS, -1);
    if (at == MAP_FAILED) return;
    pm_step("mapped", 2);
    char link[80];
    unsigned long start = (unsigned long)at;
    snprintf(link, sizeof link, "/proc/self/map_files/%lx-%lx", start, start + 4096);
    int fd = open(link, O_RDWR | O_CLOEXEC);
    printf("open: %d\n", fd < 0 ? errno : 0);
    pm_step("opened", 3);
    munmap(at, 4096);
    pt_settled("unmapped", 2);
    if (fd >= 0) close(fd);
    pt_settled("closed", 1);
}
/* The row of a private mapping whose file is closed is the latest kernel's
   alone (closed): 7.0 keeps the file with the mapping. */
static void pm_zero(const char *label, int flags, long mapped, int closed) {
    printf("%s\n", label);
    int fd = open("/dev/zero", O_RDWR | O_CLOEXEC);
    pm_step("opened", 2);
    void *at = pm_map(4096, flags, fd);
    pm_step("mapped", 1 + mapped);
    close(fd);
    if (closed) pt_settled("closed", mapped);
    if (at != MAP_FAILED) munmap(at, 4096);
    pt_settled("unmapped", 1);
}
static void pm_huge(const char *label, int flags) {
    printf("%s\n", label);
    void *at = pm_map(HUGE_PAGE, flags | MAP_ANONYMOUS | MAP_HUGETLB | MAP_NORESERVE, -1);
    pm_step("mapped", 2);
    if (at != MAP_FAILED) munmap(at, HUGE_PAGE);
    pt_settled("unmapped", 1);
}
static void pm_huge_file(void) {
    printf("a memfd of huge pages\n");
    /* MFD_HUGETLB. */
    int fd = (int)syscall(SYS_memfd_create, "m", 4);
    pm_step("made", 2);
    void *at = pm_map(HUGE_PAGE, MAP_SHARED | MAP_NORESERVE, fd);
    pm_step("mapped", 2);
    close(fd);
    pt_settled("closed", 2);
    if (at != MAP_FAILED) munmap(at, HUGE_PAGE);
    pt_settled("unmapped", 1);
}
/* A segment has its maker's, and each attachment those that attached it. */
static void pm_segment(const char *label, size_t size, int flags) {
    printf("%s\n", label);
    int id = shmget(IPC_PRIVATE, size, IPC_CREAT | 0600 | flags);
    printf("shmget: %d\n", id < 0 ? errno : 0);
    pm_step("made", 2);
    void *first = shmat(id, NULL, 0);
    pm_step("attached", 3);
    void *second = shmat(id, NULL, SHM_RDONLY);
    pm_step("attached again", 4);
    printf("shmdt: %ld\n", e(shmdt(first)));
    pt_settled("detached", 3);
    printf("IPC_RMID: %ld\n", e(shmctl(id, IPC_RMID, NULL)));
    pt_settled("removed", 3);
    printf("shmdt: %ld\n", e(shmdt(second)));
    pt_settled("detached again", 1);
}
/* The pages of a registered buffer stay, but not the files they are of. */
static void pm_registered(int ring, const char *label, void *at) {
    struct iovec buffer = {at, 4096};
    /* IORING_REGISTER_BUFFERS. */
    printf("register: %ld\n", e(syscall(SYS_io_uring_register, ring, 0, &buffer, 1)));
    pt_usage(label);
}
static void pm_pinned(int ring) {
    printf("registered buffers of io_uring\n");
    void *at = pm_map(4096, MAP_SHARED | MAP_ANONYMOUS, -1);
    if (at == MAP_FAILED) return;
    pm_step("mapped", 2);
    pm_registered(ring, "registered", at);
    munmap(at, 4096);
    pt_settled("unmapped", 1);
    /* IORING_UNREGISTER_BUFFERS. */
    printf("unregister: %ld\n", e(syscall(SYS_io_uring_register, ring, 1, NULL, 0)));
    pt_usage("unregistered");
    int fd = (int)syscall(SYS_memfd_create, "m", 0);
    if (fd < 0 || ftruncate(fd, 4096)) printf("memfd: %d\n", errno);
    pm_step("a memfd made", 2);
    at = pm_map(4096, MAP_SHARED, fd);
    if (at == MAP_FAILED) return;
    pm_registered(ring, "registered", at);
    close(fd);
    pt_settled("closed", 2);
    munmap(at, 4096);
    pt_settled("unmapped", 1);
    printf("unregister: %ld\n", e(syscall(SYS_io_uring_register, ring, 1, NULL, 0)));
    pt_usage("unregistered");
    int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    pm_step("a segment made", 2);
    at = shmat(id, NULL, 0);
    pm_step("attached", 3);
    pm_registered(ring, "registered", at);
    printf("shmdt: %ld\n", e(shmdt(at)));
    pt_settled("detached", 2);
    struct shmid_ds of;
    memset(&of, 0, sizeof of);
    printf("IPC_STAT: %ld", e(shmctl(id, IPC_STAT, &of)));
    printf(" nattch %lu\n", (unsigned long)of.shm_nattch);
    printf("IPC_RMID: %ld\n", e(shmctl(id, IPC_RMID, NULL)));
    pt_settled("removed", 1);
    printf("unregister: %ld\n", e(syscall(SYS_io_uring_register, ring, 1, NULL, 0)));
    pt_usage("unregistered");
}
static int case_proc_memory_latest(void) {
    start_session();
    pt_session = id_of(SESSION, 0);
    pt_usage("alone");
    pm_zero("/dev/zero, private", MAP_PRIVATE, 1, 1);
    return 0;
}
static int case_proc_memory(void) {
    /* The ring's file keeps the credentials from before the session. */
    char params[120] = {0};
    int ring = (int)syscall(SYS_io_uring_setup, 1, params);
    printf("ring: %d\n", ring < 0 ? errno : 0);
    start_session();
    pt_session = id_of(SESSION, 0);
    pt_usage("alone");
    pm_anonymous();
    pm_link();
    pm_zero("/dev/zero, shared", MAP_SHARED, 2, 1);
    pm_zero("/dev/zero, private", MAP_PRIVATE, 1, 0);
    pm_huge("shared huge pages", MAP_SHARED);
    pm_huge("private huge pages", MAP_PRIVATE);
    pm_huge_file();
    pm_segment("a segment", 4 * 4096, 0);
    pm_segment("a segment of huge pages", HUGE_PAGE, SHM_HUGETLB | SHM_NORESERVE);
    pm_pinned(ring);
    return 0;
}

/* keys-proc-landlock: a Landlock domain restricted with
   LANDLOCK_RESTRICT_SELF_TSYNC gives every thread of the process new
   credentials before the call returns: the threads that shared the
   caller's share its new ones, and any other gets its own. An open file
   keeps the credentials that opened it in Linux, so these threads wait on
   a condition variable, not a pipe made with the credentials TSYNC
   replaces. */
struct cv_worker {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    char command, result;
};
static struct cv_worker cv_workers[2];
static void *cv_work(void *arg) {
    struct cv_worker *w = arg;
    for (;;) {
        pthread_mutex_lock(&w->lock);
        while (!w->command) pthread_cond_wait(&w->changed, &w->lock);
        char c = w->command;
        pthread_mutex_unlock(&w->lock);
        if (c == 'q') return NULL;
        /* setuid commits credentials even when the ID stays. */
        long r = c == 's' ? e(syscall(SYS_setuid, getuid())) : -1;
        pthread_mutex_lock(&w->lock);
        w->command = 0;
        w->result = r ? 'e' : 'o';
        pthread_cond_broadcast(&w->changed);
        pthread_mutex_unlock(&w->lock);
    }
}
static void cv_start(struct cv_worker *w) {
    pthread_mutex_init(&w->lock, NULL);
    pthread_cond_init(&w->changed, NULL);
    if (pthread_create(&w->thread, NULL, cv_work, w)) {
        printf("start failed\n");
        exit(1);
    }
}
static void cv_ask(const char *label, struct cv_worker *w, char command) {
    pthread_mutex_lock(&w->lock);
    w->command = command;
    w->result = 0;
    pthread_cond_broadcast(&w->changed);
    while (command != 'q' && !w->result) pthread_cond_wait(&w->changed, &w->lock);
    char c = w->result;
    pthread_mutex_unlock(&w->lock);
    if (label) printf("%s: %s\n", label, c == 'o' ? "ok" : "failed");
}
static long pl_restrict(void) {
    unsigned long long handled[3] = {1ULL << 2, 0, 0}; /* LANDLOCK_ACCESS_FS_READ_FILE */
    long ruleset = syscall(444, handled, sizeof handled, 0L);
    if (ruleset < 0) return -2;
    int root = (int)syscall(SYS_open, "/", O_PATH);
    struct __attribute__((packed)) {
        unsigned long long allowed;
        int parent;
    } beneath = {1ULL << 2, root};
    long r = syscall(445, ruleset, 1L /* LANDLOCK_RULE_PATH_BENEATH */, &beneath, 0L);
    if (r == 0) r = syscall(446, ruleset, 1L << 3 /* LANDLOCK_RESTRICT_SELF_TSYNC */);
    close(root);
    close((int)ruleset);
    return r < 0 ? -errno : 0;
}
static int case_proc_landlock(void) {
    start_session();
    pt_session = id_of(SESSION, 0);
    cv_start(&cv_workers[0]);
    cv_start(&cv_workers[1]);
    pt_usage("three threads");
    cv_ask("b setuid", &cv_workers[1], 's');
    pt_usage("b own");
    long r = pl_restrict();
    printf("restrict with tsync: %s\n", r ? "failed" : "ok");
    /* The caller and a share new credentials, b has its own. */
    pt_settled("after tsync", 2);
    for (int k = 1; k >= 0; k--) {
        cv_ask(NULL, &cv_workers[k], 'q');
        pthread_join(cv_workers[k].thread, NULL);
    }
    return 0;
}

/* keys-proc-userns: setns and unshare into a user namespace give the
   caller new credentials. Both need a single thread, so the old ones are
   freed (no file made with them stays open); a thread made after shares
   the new ones until it changes its own. The helper leaves the session
   keyring before it makes the namespace the case joins, so it holds the
   keyring no more. */
static int write_self(const char *file, const char *text) {
    char path[64];
    snprintf(path, sizeof path, "/proc/self/%s", file);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    long r = fd < 0 ? -1 : write(fd, text, strlen(text));
    if (fd >= 0) close(fd);
    return r == (long)strlen(text) ? 0 : -1;
}
static int map_own_uid(void) { return write_self("uid_map", "0 0 1"); }
static int case_proc_userns(void) {
    start_session();
    pt_session = id_of(SESSION, 0);
    pt_usage("alone");
    int ready[2], hold[2];
    if (pipe(ready) || pipe(hold)) return 1;
    fflush(stdout);
    pid_t helper = fork();
    if (helper == 0) {
        close(ready[0]);
        close(hold[1]);
        /* gid 0 mapped too, which an unshare of a user namespace in the
           namespace needs. */
        char ok = keyctl(1, 0, 0, 0, 0) > 0 && unshare(CLONE_NEWUSER) == 0 &&
                          map_own_uid() == 0 && write_self("setgroups", "deny") == 0 &&
                          write_self("gid_map", "0 0 1") == 0
                      ? 'o'
                      : 'e';
        if (write(ready[1], &ok, 1) != 1) _exit(1);
        char c;
        while (read(hold[0], &c, 1) > 0) {
        }
        _exit(0);
    }
    close(ready[1]);
    close(hold[0]);
    char ok = 0;
    if (read(ready[0], &ok, 1) != 1) ok = 'x';
    printf("helper's namespace: %s\n", ok == 'o' ? "ok" : "failed");
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/user", helper);
    int ns = open(path, O_RDONLY | O_CLOEXEC);
    /* The pipes keep the credentials that made them in Linux; let the
       helper go before setns replaces them. */
    close(ready[0]);
    close(hold[1]);
    waitpid(helper, NULL, 0);
    printf("setns: %s\n", ns >= 0 && setns(ns, CLONE_NEWUSER) == 0 ? "ok" : "failed");
    if (ns >= 0) close(ns);
    pt_settled("after setns", 1);
    printf("unshare: %s\n", unshare(CLONE_NEWUSER) == 0 ? "ok" : "failed");
    printf("uid_map: %s\n", map_own_uid() == 0 ? "ok" : "failed");
    pt_settled("after unshare", 1);
    pt_start(&pt_workers[0]);
    pt_usage("a shares");
    pt_ask("a setuid", &pt_workers[0], 's');
    pt_usage("a own");
    if (write(pt_workers[0].command[1], "q", 1) != 1) return 1;
    pthread_join(pt_workers[0].thread, NULL);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    self = argc > 2 ? argv[2] : "/keys";
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20);
    if (!strcmp(mode, "keys-calls")) return case_calls();
    if (!strcmp(mode, "keys-keyrings")) return case_keyrings();
    if (!strcmp(mode, "keys-threads")) return case_threads();
    if (!strcmp(mode, "keys-exec-child")) return case_exec_child(self);
    if (!strcmp(mode, "keys-parent")) return case_parent();
    if (!strcmp(mode, "keys-permissions")) return case_permissions();
    if (!strcmp(mode, "keys-copy-out")) return case_copy_out();
    if (!strcmp(mode, "keys-sysctl")) return case_sysctl();
    if (!strcmp(mode, "keys-proc")) return case_proc();
    if (!strcmp(mode, "keys-proc-files")) return case_proc_files();
    if (!strcmp(mode, "keys-proc-holders")) return case_proc_holders();
    if (!strcmp(mode, "keys-holders-child") && argc > 3) return case_holders_child(argv[3]);
    if (!strcmp(mode, "keys-proc-memory")) return case_proc_memory();
    if (!strcmp(mode, "keys-proc-memory-latest")) return case_proc_memory_latest();
    if (!strcmp(mode, "keys-proc-threads")) return case_proc_threads();
    if (!strcmp(mode, "keys-proc-landlock")) return case_proc_landlock();
    if (!strcmp(mode, "keys-proc-userns")) return case_proc_userns();
    printf("unknown mode %s\n", mode);
    return 2;
}
