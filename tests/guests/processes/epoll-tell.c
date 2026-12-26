/* What an epoll is told of as a call changes what its file gives: a line for
   each row, in a network namespace of its own (so as root). Each wait gives
   the events that came, in order, as data:events. It calls the kernel itself,
   as musl's wrappers would copy or check some arguments. */
typedef unsigned long U;
typedef long I;
static I sc(I n, U a, U b, U c, U d, U e, U f) {
    register U r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    I r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}
#define S(n, a, b, c) sc(n, (U)(a), (U)(b), (U)(c), 0, 0, 0)
#define NB 0x800
#define ET 0x80000000U
#define COUNT(a) (int)(sizeof(a) / sizeof(a[0]))
struct Ev { unsigned events; U data; } __attribute__((packed));
struct Poll { int fd; short events, revents; };
static char out[65536], big[65536];
static int at;
static void text(const char *s) { while (*s) out[at++] = *s++; }
static void number(I v) {
    char b[24]; int n = 0;
    if (v < 0) { out[at++] = '-'; v = -v; }
    do b[n++] = (char)('0' + v % 10); while (v /= 10);
    while (n) out[at++] = b[--n];
}
static void hex(U v) {
    int s = 60;
    while (s && !(v >> s & 15)) s -= 4;
    for (; s >= 0; s -= 4) out[at++] = "0123456789abcdef"[v >> s & 15];
}
static void say(const char *name, I v) { out[at++] = ' '; text(name); out[at++] = '='; number(v); }
static void row(const char *name, int n) { text(name); out[at++] = ' '; number(n); out[at++] = ':'; }
static void end(void) { out[at++] = '\n'; S(1, 1, out, at); at = 0; }
static void nap(U ms) { U t[2] = {0, ms * 1000000}; S(35, t, 0, 0); }
static U now(void) { U t[2]; S(228, 1, t, 0); return t[0] * 1000 + t[1] / 1000000; }
static I ep(void) { return S(291, 0, 0, 0); }
static I ctl(I e, I op, I fd, unsigned mask, U data) { struct Ev ev = {mask, data}; return sc(233, (U)e, (U)op, (U)fd, (U)&ev, 0, 0); }
static I waits(const char *name, I e) {
    struct Ev got[8]; I n = sc(232, (U)e, (U)got, 8, 0, 0, 0);
    out[at++] = ' '; text(name); out[at++] = '[';
    if (n < 0) number(n);
    for (I i = 0; i < n; i++) { if (i) out[at++] = ' '; number((I)got[i].data); out[at++] = ':'; hex(got[i].events); }
    out[at++] = ']';
    return n;
}
static void quiet(I e) { struct Ev got[8]; for (int i = 0; i < 3; i++) sc(232, (U)e, (U)got, 8, 0, 0, 0); }
static I bits(I fd) { struct Poll p = {(int)fd, 0x203f, 0}; S(7, &p, 1, 0); return p.revents; }
static void set(I fd, int level, int name, int v) { sc(54, (U)fd, (U)level, (U)name, (U)&v, 4, 0); }

/* Terminals: each side's room, filled by its writes, as each call on either
   side makes some or not. */
static int held(I fd) { int n = 0; S(16, fd, 0x541b, &n); return n; }
/* Until `other` holds all it takes, 4095 bytes, and what waits for that takes
   no more either. */
static void fill(I fd, I other) {
    for (int quiet_ = 0, i = 0; quiet_ < 3 && i < 2000; i++) {
        I n = 0, r; while ((r = S(1, fd, big, 4096)) > 0) n += r;
        quiet_ = n || held(other) < 4095 ? 0 : quiet_ + 1; nap(3);
    }
}
static void terminals(void) {
    static const unsigned masks[] = {4, 4 | ET, 5, 5 | ET};
    int again = 0;
    for (int side = 0; side < 2; side++) for (int call = 0; call < 9; call++) for (int m = 0; m < COUNT(masks); m++) {
        /* A flush of the slave's own output and a termios change: limitations.md. */
        if (call == 7 || (side && (call == 1 || call == 2))) continue;
        int zero = 0, num = 0, i = 9; unsigned t[16] = {0}; char path[20] = "/dev/pts/";
        I a = sc(257, (U)-100, (U)"/dev/ptmx", 2 | 0x100 | NB, 0, 0, 0);
        S(16, a, 0x40045431, &zero); S(16, a, 0x80045430, &num);
        if (num >= 100) path[i++] = (char)('0' + num / 100);
        if (num >= 10) path[i++] = (char)('0' + num / 10 % 10);
        path[i++] = (char)('0' + num % 10); path[i] = 0;
        I b = sc(257, (U)-100, (U)path, 2 | 0x100 | NB, 0, 0, 0);
        S(16, b, 0x5401, t); t[0] = t[1] = t[3] = 0; S(16, b, 0x5402, t);
        I full = side ? b : a, other = side ? a : b;
        fill(full, other);
        I e = ep(), o = ep(); ctl(e, 1, full, masks[m], 1); ctl(o, 1, e, 1 | ET, 2);
        row(side ? "slave" : "master", call * 10 + m);
        waits("before", e); quiet(e); quiet(o);
        if (call < 3) say("own", S(16, full, 0x540b, call));
        else if (call < 6) say("other", S(16, other, 0x540b, call - 3));
        else if (call == 6) say("read", S(0, other, big, 4096) > 0);
        /* What waited refills the other side, late or not. */
        if (call == 3 || call == 5 || call == 6) for (int n = 0; n < 200 && held(other) < 4095; n++) nap(1);
        nap(10);
        I told = waits("outer", o); waits("then", e); waits("again", e); say("poll", bits(full)); say("room", S(1, full, "x", 1));
        /* A read tells the writer only if it leaves little. Now and then what
           waited refills the side before that is looked at, and nobody is
           told: the row is asked again. */
        if (call == 6 && !told && again < 9) { again++; m--; at = 0; } else { again = 0; end(); }
        S(3, e, 0, 0); S(3, o, 0, 0); S(3, b, 0, 0); S(3, a, 0, 0);
    }
}
/* What each call on a terminal tells of either side: edge-triggered waits for
   input, for output and for a priority event, with the master in packet mode
   and not. */
static I master, slave;
static char name[20];
static I open_slave(void) { return sc(257, (U)-100, (U)name, 2 | 0x100 | NB, 0, 0, 0); }
static void terminal(void) {
    int zero = 0, num = 0, i = 9; const char *dir = "/dev/pts/";
    for (int n = 0; n < 9; n++) name[n] = dir[n];
    master = sc(257, (U)-100, (U)"/dev/ptmx", 2 | 0x100 | NB, 0, 0, 0);
    S(16, master, 0x40045431, &zero); S(16, master, 0x80045430, &num);
    if (num >= 100) name[i++] = (char)('0' + num / 100);
    if (num >= 10) name[i++] = (char)('0' + num / 10 % 10);
    name[i++] = (char)('0' + num % 10); name[i] = 0;
    slave = open_slave();
}
static void modes(unsigned input, unsigned local, int request) {
    unsigned t[16]; S(16, slave, 0x5401, t); t[0] = input; t[1] = 0; t[3] = local; S(16, slave, request, t);
}
enum { ISIG = 1, ICANON = 2, ECHO = 8, IXON = 0x400, SET = 0x5402, SETF = 0x5404, XONC = 0x540a, FLSH = 0x540b, STI = 0x5412, HANG = 0x5437 };
static void before(int call) {
    modes(call == 24 || call > 32 ? IXON : 0, call == 1 ? ICANON : call == 3 || call == 25 ? ECHO : call == 31 ? ISIG : 0, SET);
    switch (call) {
    case 5: case 18: S(1, slave, "a", 1); break;
    case 6: case 15: case 31: case 32: S(1, master, "a", 1); break;
    case 8: case 24: case 25: S(16, slave, XONC, 0); if (call == 25) S(1, master, "a", 1); break;
    case 10: S(16, master, XONC, 0); break;
    case 30: S(3, slave, 0, 0); break;
    case 34: S(1, master, "\x13", 1); break;
    }
}
static I act(int call) {
    char c = 'a';
    switch (call) {
    case 1: return S(1, master, "a\n", 2);
    case 2: case 3: return S(1, master, "a", 1);
    case 4: return S(1, slave, "a", 1);
    case 5: return S(0, master, big, 64);
    case 6: return S(0, slave, big, 64);
    case 7: return S(16, slave, XONC, 0);
    case 8: case 25: return S(16, slave, XONC, 1);
    case 9: return S(16, master, XONC, 0);
    case 10: return S(16, master, XONC, 1);
    case 11: case 12: return S(16, slave, XONC, call - 9);
    case 13: case 14: return S(16, master, XONC, call - 11);
    case 15: case 16: case 17: return S(16, slave, FLSH, call - 15);
    case 18: case 19: case 20: return S(16, master, FLSH, call - 18);
    case 21: return S(16, master, STI, &c);
    case 22: return S(16, slave, STI, &c);
    case 23: case 24: modes(0, 0, SET); return 0;
    case 26: return S(3, slave, 0, 0);
    case 27: return S(3, master, 0, 0);
    case 28: return S(16, slave, HANG, 0);
    case 29: return S(16, master, HANG, 0);
    case 30: slave = open_slave(); return slave > 0;
    case 31: return S(1, master, "\x03", 1);
    case 32: modes(0, 0, SETF); return 0;
    case 33: return S(1, master, "\x13", 1);
    case 34: return S(1, master, "\x11", 1);
    }
    return 0;
}
/* What a side was sent has come, echoes and all: a thread of the kernel's own
   hands it over, and a poll that finds nothing yet waits for that. A side with
   input already does not, so `^C` is waited for by what it clears. */
static void settle(int call) {
    for (int n = 0; n < 3; n++) { struct Poll p = {(int)(n & 1 ? master : slave), 1, 0}; S(7, &p, 1, 0); }
    if (call == 31) for (int n = 0; n < 1000 && held(slave); n++) nap(1);
    nap(5);
}
static void calls(void) {
    static const unsigned masks[] = {1 | ET, 4 | ET, 2 | ET};
    static const char *const names[] = {"in", "out", "pri"};
    for (int call = 0; call < 35; call++) for (int packet = 0; packet < 2; packet++) for (int side = 0; side < 2; side++) {
        /* One side cannot be watched as it closes or before it opens. */
        if ((side && (call == 26 || call == 30)) || (!side && call == 27)) continue;
        /* Known differences (docs/guide/limitations.md). */
        if ((!packet && !side && (call == 25 || call == 28)) || (side && call == 29)) continue;
        terminal(); S(16, master, 0x5420, &packet); before(call); settle(0);
        I e[3];
        for (int m = 0; m < 3; m++) { e[m] = ep(); ctl(e[m], 1, side ? slave : master, masks[m], 1); quiet(e[m]); }
        row(side ? "slave" : "master", call * 10 + packet); say("gives", act(call)); settle(call);
        for (int m = 0; m < 3; m++) { waits(names[m], e[m]); S(3, e[m], 0, 0); }
        end(); if (call != 26) S(3, slave, 0, 0); if (call != 27) S(3, master, 0, 0);
    }
}
/* Datagrams that leave, are dropped or fail, of a sender seen before. */
struct Udp { I s, to; unsigned address[7]; int len; };
static struct Udp udp(int v6) {
    struct Udp u; u.to = S(41, v6 ? 10 : 2, 2 | NB, 0); u.s = S(41, v6 ? 10 : 2, 2 | NB, 0); u.len = v6 ? 28 : 16;
    for (int i = 0; i < 7; i++) u.address[i] = 0;
    u.address[0] = v6 ? 10 : 2;
    if (v6) u.address[5] = 1u << 24; else u.address[1] = 0x0100007f;
    S(49, u.to, u.address, u.len); S(51, u.to, u.address, &u.len);
    return u;
}
static I to(struct Udp *u, const void *p, U n, int flags) { return sc(44, (U)u->s, (U)p, n, (U)flags, (U)u->address, (U)u->len); }
static I leave(struct Udp *u, int n) {
    switch (n % 16) {
    case 0: return to(u, "abc", 3, 0);
    case 1: S(3, u->to, 0, 0); return to(u, "abc", 3, 0);
    case 2: return to(u, (void *)8, 3, 0);
    case 3: return to(u, (void *)8, 3, 0x8000);
    case 4: return to(u, big, 65508, 0);
    case 5: set(u->s, 17, 103, 1); return to(u, big, 200, 0);
    case 6: set(u->s, 17, 103, 1); return to(u, big, 200, 0x8000);
    case 7: set(u->s, 17, 103, 1); return to(u, big, 20, 0);
    case 8: set(u->s, 17, 103, 60000); return to(u, big, 60001, 0);
    default: return to(u, "abc", 3, 0x8000);
    }
}
static I after(struct Udp *u, int n) {
    switch (n % 16) {
    case 6: return to(u, "d", 1, 0);
    case 9: return to(u, "d", 1, 0);
    case 10: return to(u, (void *)8, 1, 0);
    case 11: set(u->s, 17, 1, 1); set(u->s, 17, 1, 0); return 0;
    case 12: set(u->s, 17, 103, 1); to(u, big, 200, 0x8000); set(u->s, 17, 1, 1); set(u->s, 17, 1, 0); return 0;
    case 13: { unsigned none[4] = {0}; return S(42, u->s, none, 16); }
    case 14: return S(48, u->s, 1, 0);
    case 15: return to(u, big, 65535, 0x8000);
    }
    return 0;
}
static void datagrams(void) {
    for (int kind = 0; kind < 4; kind++) for (int n = 0; n < 16; n++) {
        /* kind 2 and 3: into a rejecting route, 3 asking for errors. */
        struct Udp u = udp(kind > 0);
        if (kind > 1) { u.address[2] = 0xb80d0120; u.address[3] = 0x0900; u.address[5] = 5u << 24; }
        if (kind == 3) set(u.s, 41, 25, 1);
        I e = ep(), o = ep(), d = ep(); ctl(e, 1, u.s, 4 | ET, 1); ctl(o, 1, e, 1 | ET, 2); ctl(d, 1, u.s, 4, 1);
        quiet(e); quiet(o);
        row(kind == 0 ? "udp4" : kind == 1 ? "udp6" : kind == 2 ? "rejected" : "rejected-asking", n);
        say("sent", leave(&u, n));
        waits("outer", o); waits("own", e); waits("again", e); quiet(o);
        say("next", after(&u, n));
        waits("outer", o); waits("own", e); waits("again", e); waits("level", d);
        end(); S(3, e, 0, 0); S(3, o, 0, 0); S(3, d, 0, 0); S(3, u.s, 0, 0); S(3, u.to, 0, 0);
    }
}
/* A datagram leaves its sender before it comes to its receiver. */
static void orders(void) {
    for (int kind = 0; kind < 5; kind++) for (int first = 0; first < 2; first++) {
        /* 127.0.0.1, ::1, 127.255.255.255, 224.0.0.1 out of lo, and an address lo's route takes. */
        int v6 = kind == 1; struct Udp u = udp(v6); unsigned any[7] = {v6 ? 10 : 2, 0, 0, 0, 0, 0, 0}, lo[2] = {0, 0x0100007f}; int len = 28;
        S(3, u.to, 0, 0); u.to = S(41, v6 ? 10 : 2, 2 | NB, 0); S(49, u.to, any, u.len); S(51, u.to, any, &len);
        u.address[0] = any[0]; if (kind == 2) { u.address[1] = 0xffffff7f; set(u.s, 1, 6, 1); }
        if (kind == 3) { u.address[1] = 0x010000e0; sc(54, (U)u.s, 0, 32, (U)&lo[1], 4, 0); unsigned join[2] = {0x010000e0, 0x0100007f}; sc(54, (U)u.to, 0, 35, (U)join, 8, 0); }
        if (kind == 4) u.address[1] = 0x0909090a;
        I e = ep(); ctl(e, 1, first ? u.to : u.s, first ? 1 | ET : 4 | ET, first ? 2 : 1); ctl(e, 1, first ? u.s : u.to, first ? 4 | ET : 1 | ET, first ? 1 : 2); quiet(e);
        row("order", kind * 10 + first); say("sent", to(&u, "abc", 3, 0)); waits("both", e);
        say("kept", to(&u, "abc", 3, 0x8000)); waits("both", e); say("sent", to(&u, "d", 1, 0)); waits("both", e);
        set(u.s, 17, 103, 2); say("segments", to(&u, "abcde", 5, 0)); waits("both", e); end();
        S(3, e, 0, 0); S(3, u.s, 0, 0); S(3, u.to, 0, 0);
    }
}
/* How long a wait already sleeping takes to hear of one. */
static void sleeping(void) {
    static const int rows[] = {0, 1, 5, 6, 9, 12, 32, 38, 48, 65};
    for (int r = 0; r < COUNT(rows); r++) for (int nested = 0; nested < 2; nested++) {
        int n = rows[r], kind = n / 16; struct Udp u = udp(kind == 2 || kind == 3); I e = ep(), o = ep(), fd = u.s, other = -1;
        if (kind == 2 || kind == 3) { u.address[2] = 0xb80d0120; u.address[3] = 0x0900; u.address[5] = 5u << 24; }
        if (kind == 3) set(u.s, 41, 25, 1);
        if (kind == 4) {
            int zero = 0, num = 0, i = 9; unsigned t[16] = {0}; char path[20] = "/dev/pts/";
            fd = sc(257, (U)-100, (U)"/dev/ptmx", 2 | 0x100 | NB, 0, 0, 0);
            S(16, fd, 0x40045431, &zero); S(16, fd, 0x80045430, &num);
            if (num >= 100) path[i++] = (char)('0' + num / 100);
            if (num >= 10) path[i++] = (char)('0' + num / 10 % 10);
            path[i++] = (char)('0' + num % 10); path[i] = 0;
            other = sc(257, (U)-100, (U)path, 2 | 0x100 | NB, 0, 0, 0);
            S(16, other, 0x5401, t); t[0] = t[1] = t[3] = 0; S(16, other, 0x5402, t); fill(fd, other);
        }
        ctl(e, 1, fd, 4 | ET, 1); ctl(o, 1, e, 1 | ET, 2); 
        if (n == 6 || n == 38 || n == 12) set(u.s, 17, 103, 1);
        if (n == 6 || n == 38 || n == 12) to(&u, big, 200, 0x8000);
        if (n == 9) to(&u, "abc", 3, 0x8000);
        quiet(e); quiet(o);
        I pid = S(57, 0, 0, 0);
        if (pid < 0) { row("fork", pid); end(); S(231, 1, 0, 0); }
        if (!pid) {
            nap(100);
            if (kind == 4) S(16, other, 0x540b, 0);
            else if (n == 6 || n == 38 || n == 9) to(&u, "d", 1, 0);
            else if (n == 12) { set(u.s, 17, 1, 1); set(u.s, 17, 1, 0); }
            else { if (n == 1) S(3, u.to, 0, 0); leave(&u, n % 16); }
            for (;;) S(34, 0, 0, 0); /* Its end would wake the wait. */
        }
        if (n == 1) S(3, u.to, 0, 0);
        struct Ev got[4]; U from = now(); I w = sc(232, (U)(nested ? o : e), (U)got, 4, 6000, 0, 0); U took = now() - from;
        row(nested ? "sleeping-nested" : "sleeping", n); say("events", w);
        text(took < 4000 ? " in time" : " late");
        end(); S(62, pid, 9, 0); S(61, pid, 0, 0);
        S(3, e, 0, 0); S(3, o, 0, 0); S(3, u.s, 0, 0); S(3, u.to, 0, 0); if (kind == 4) { S(3, other, 0, 0); S(3, fd, 0, 0); }
    }
}
/* The order of three signal files, as a signal wakes them all. */
static void signals(void) {
    U one = 1UL << 9, none[2] = {0, 0};
    sc(14, 0, (U)&one, 0, 8, 0, 0);
    for (int m = 0; m < 2; m++) for (int n = 0; n < 12; n++) {
        I e = ep(), q[3]; unsigned mask = 1 | (m ? ET : 0);
        for (int i = 0; i < 3; i++) q[i] = sc(289, (U)-1, (U)&one, 8, NB, 0, 0);
        for (int i = 0; i < 3; i++) ctl(e, 1, q[i], mask, (U)i + 1);
        if (n > 5) quiet(e);
        if (n % 6 == 1) ctl(e, 3, q[0], mask, 1);
        if (n % 6 == 2) ctl(e, 3, q[1], mask, 2);
        if (n % 6 == 3) { ctl(e, 3, q[2], mask, 3); ctl(e, 3, q[0], mask, 1); ctl(e, 3, q[1], mask, 2); }
        if (n % 6 == 4) { ctl(e, 2, q[0], 0, 0); ctl(e, 1, q[0], mask, 1); }
        if (n % 6 == 5) { ctl(e, 3, q[0], 0, 1); ctl(e, 3, q[0], mask, 1); }
        S(62, S(39, 0, 0, 0), 10, 0);
        row(m ? "signals-edge" : "signals", n); waits("first", e); waits("again", e);
        S(1, 0, 0, 0); sc(128, (U)&one, 0, (U)none, 8, 0, 0); end();
        S(3, e, 0, 0); for (int i = 0; i < 3; i++) S(3, q[i], 0, 0);
    }
}
/* An epoll of an epoll that has a ready file, as a setting or a file changes. */
static void settings(void) {
    for (int n = 0; n < 4; n++) for (int m = 0; m < 2; m++) {
        if (n == 2 && m) continue; /* Another file's change: limitations.md. */
        I e = ep(), o = ep(), v = S(290, 1, NB, 0), w = S(290, 0, NB, 0); U one = 1;
        ctl(e, 1, v, 1, 1); ctl(o, 1, e, 1 | (m ? ET : 0), 2); quiet(o);
        I p = S(257, -100, "/proc/sys/net/ipv4/tcp_notsent_lowat", 1), r = 0;
        if (n == 1) r = S(1, p, "1000", 4);
        if (n == 2) r = S(1, w, &one, 8);
        if (n == 3) r = S(1, v, &one, 8);
        row("setting", n * 10 + m); say("did", r); waits("outer", o); waits("again", o); waits("inner", e); end();
        S(3, e, 0, 0); S(3, o, 0, 0); S(3, v, 0, 0); S(3, w, 0, 0); S(3, p, 0, 0);
    }
}
/* A send whose bytes cannot be read, of a TCP socket shut down with no
   connection, refused before, or connected after. */
static I send_as(I s, int way) {
    struct { const void *base; U len; } iov = {(void *)8, 3};
    struct { void *name; U nl; void *iov; U n; void *c; U cl; U flags; } m = {0, 0, &iov, 1, 0, 0, 0};
    if (way == 0) return sc(44, (U)s, 8, 3, 0x4040, 0, 0);
    if (way == 1) return S(1, s, 8, 3);
    if (way == 2) return sc(46, (U)s, (U)&m, 0x4040, 0, 0, 0);
    if (way == 3) return S(20, s, &iov, 1);
    return sc(44, (U)s, (U)"abc", 3, 0x4040, 0, 0);
}
static void sends(void) {
    U ignore[4] = {1, 0x4000000, 0, 0}; sc(13, 13, (U)ignore, 0, 8, 0, 0);
    for (int how = 0; how < 4; how++) for (int kind = 0; kind < 4; kind++) for (int way = 0; way < 5; way++) {
        unsigned a[4] = {2, 0x0100007f, 0, 0}, none[4] = {0}; int len = 16;
        I l = S(41, 2, 1 | NB, 0), s = S(41, 2, 1 | NB, 0); S(49, l, a, 16); S(51, l, a, &len);
        if (kind == 1 || kind == 3) { S(42, s, a, 16); S(42, s, none, 16); }
        S(50, l, 4, 0);
        row("send", how * 100 + kind * 10 + way);
        say("shut", how < 3 ? S(48, s, how, 0) : 0);
        if (kind > 1) { say("connect", S(42, s, a, 16)); struct Poll w = {(int)s, 4, 0}; S(7, &w, 1, 1000); }
        say("first", send_as(s, way)); say("next", send_as(s, way)); end();
        S(3, s, 0, 0); S(3, l, 0, 0);
    }
}
/* INET_DIAG_SHUTDOWN (8) of a bound socket shut down with no connection. */
static void diag(void) {
    I d = S(41, 16, 3, 4);
    for (int kind = 0; kind < 4; kind++) for (int how = 0; how < 4; how++) {
        unsigned a[4] = {2 | 0x411fu << 16, 0x0100007f, 0, 0}, none[4] = {0}, l[4] = {2, 0x0100007f, 0, 0}; int len = 16, on = 1;
        I s = S(41, 2, 1 | NB, 0), x = S(41, 2, 1 | NB, 0); set(s, 1, 2, on); S(49, x, l, 16); S(51, x, l, &len);
        I b = S(49, s, a, 16);
        if (kind == 1) { S(42, s, l, 16); }
        if (kind == 2) { S(42, s, l, 16); S(42, s, none, 16); }
        if (kind == 3) S(50, s, 4, 0);
        I r = how < 3 ? S(48, s, how, 0) : 0;
        row("diag", kind * 10 + how); say("bind", b); say("shut", r);
        struct { unsigned len; unsigned short type, flags; unsigned seq, pid; unsigned char family, protocol, ext, pad; unsigned states; unsigned id[12]; } q = {72, 20, 0x301, 1, 0, 2, 6, 1 << 7, 0, 0x3fff, {0}};
        S(1, d, &q, 72);
        for (int done = 0; !done;) {
            I n = S(0, d, big, sizeof big); if (n <= 0) { say("read", n); break; }
            for (I i = 0; i + 16 <= n;) {
                unsigned mlen = *(unsigned *)(big + i); unsigned short type = *(unsigned short *)(big + i + 4);
                if (type == 3 || type == 2 || mlen < 16) { done = 1; break; }
                unsigned char *m = (unsigned char *)big + i + 16;
                if (*(unsigned short *)(m + 4) == 0x411f) {
                    say("state", m[1]);
                    for (unsigned k = 72; k + 4 <= mlen - 16;) { unsigned short al = *(unsigned short *)(m + k), ty = *(unsigned short *)(m + k + 2); if (al < 4) break; if (ty == 8) say("shutdown", m[k + 4]); k += (al + 3u) & ~3u; }
                }
                i += (mlen + 3) & ~3u;
            }
        }
        end(); S(3, s, 0, 0); S(3, x, 0, 0);
    }
}
static void setup(void) {
    int s; struct { char name[16]; short flags; char pad[22]; } up = {"lo", 1, {0}};
    row("setup", 0); say("unshare", S(272, 0x40000000, 0, 0));
    s = (int)S(41, 2, 2, 0); say("up", S(16, s, 0x8914, &up)); S(3, s, 0, 0);
    s = (int)S(41, 16, 3, 0);
    static const unsigned char route[] = {56, 0, 0, 0, 24, 0, 5, 6, 1, 0, 0, 0, 0, 0, 0, 0, 10, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0,
        20, 0, 1, 0, 0x20, 1, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 4, 0, 1, 0, 0, 0};
    say("route", S(1, s, route, sizeof route)); S(0, s, big, 4096); say("ack", *(int *)(big + 16));
    /* 10.9.9.0/24 through `lo` too, for `orders`. */
    static const unsigned char four[] = {44, 0, 0, 0, 24, 0, 5, 6, 1, 0, 0, 0, 0, 0, 0, 0, 2, 24, 0, 0, 254, 3, 253, 1, 0, 0, 0, 0,
        8, 0, 1, 0, 10, 9, 9, 0, 8, 0, 4, 0, 1, 0, 0, 0};
    say("route", S(1, s, four, sizeof four)); S(0, s, big, 4096); say("ack", *(int *)(big + 16)); S(3, s, 0, 0); end();
}
/* One that waits for a neighbour nobody has, until that gives up. */
static unsigned char request[256];
static int put(int at_, const void *p, int n) { for (int i = 0; i < n; i++) request[at_ + i] = ((const unsigned char *)p)[i]; return at_ + n; }
static int attribute(int at_, unsigned short type, const void *p, int n) {
    unsigned short head[2] = {(unsigned short)(4 + n), type};
    return (put(put(at_, head, 4), p, n) + 3) & ~3;
}
static void ask(I s, unsigned short type, int len) {
    struct { unsigned len; unsigned short type, flags; unsigned seq, pid; } h = {(unsigned)len, type, 0x405, 1, 0};
    put(0, &h, 16); S(1, s, request, len); S(0, s, big, 4096); say("ack", *(int *)(big + 16));
    for (int i = 0; i < COUNT(request); i++) request[i] = 0;
}
static void neighbours(void) {
    static const unsigned char here[] = {10, 0, 0, 1};
    I s = S(41, 16, 3, 0);
    row("pair", 0);
    int link[4] = {0, 1000, 0, 0}, peer[4] = {0, 1001, 0, 0}, n = put(16, link, 16);
    n = attribute(n, 3, "va", 3);
    int info = n, data, inner;
    n = attribute(n + 4, 1, "veth", 5); data = n; inner = n + 4; n = put(inner + 4, peer, 16); n = attribute(n, 3, "vb", 3);
    unsigned short nest[2] = {(unsigned short)(n - inner), 1}; put(inner, nest, 4);
    nest[0] = (unsigned short)(n - data); nest[1] = 2; put(data, nest, 4);
    nest[0] = (unsigned short)(n - info); nest[1] = 18; put(info, nest, 4);
    ask(s, 16, n);
    for (int i = 1001; i >= 1000; i--) { int up[4] = {0, i, 1, 1}; n = put(16, up, 16); ask(s, 16, n); }
    unsigned char address[8] = {2, 24, 0, 0, 0xe8, 3, 0, 0}; n = put(16, address, 8); n = attribute(n, 2, here, 4); n = attribute(n, 1, here, 4); ask(s, 20, n);
    end(); S(3, s, 0, 0);
    struct Udp u = udp(0); u.address[1] = 0x0900000a;
    I e = ep(), o = ep(); ctl(e, 1, u.s, 4 | ET, 1); ctl(o, 1, e, 1 | ET, 2); quiet(e); quiet(o);
    row("neighbour", 0); say("sent", to(&u, "abc", 3, 0)); waits("outer", o); waits("own", e);
    struct Ev got[4]; U from = now(); I w = sc(232, (U)o, (U)got, 4, 10000, 0, 0); U took = now() - from;
    say("events", w); text(took < 1500 ? " early" : took < 9000 ? " in time" : " late"); waits("own", e); waits("again", e); end();
}
int main(int argc, char **argv) {
    /* The mode is `epoll-tell-` and one of these. */
    const char *mode = argc > 1 ? argv[1] + 11 : "";
    setup();
    switch (mode[0]) {
    case 'c': calls(); break;
    case 'd': datagrams(); break;
    case 'n': neighbours(); break;
    case 'o': orders(); break;
    case 't': terminals(); break;
    default:
        if (mode[1] == 'l') sleeping();
        if (mode[1] == 'i') signals();
        if (mode[2] == 't') settings();
        if (mode[2] == 'n') { sends(); diag(); }
    }
    return 0;
}
