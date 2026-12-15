"""Finds guest printf rows whose output may depend on the order of argument evaluation.

C leaves the order in which a call's arguments are evaluated unspecified, and
gcc evaluates them right to left. A row such as

    printf("write=%ld read=%ld\\n", e(write(fd, "x", 1)), e(read(fd, &c, 1)));

therefore reads before it writes. The same binary runs natively and emulated,
so the differential tests cannot see this: both sides print the same wrong
row. #1548, #1550 and #1551 fixed such rows by hand.

A name list of calls that change state missed rows in the second audit, so this
check does not rely on one. Every printf-family call is a candidate when two or
more of its arguments after the format call a function (or read errno) that is
not in VALUE_ONLY, a list of functions that depend only on the values passed to
them. A name missing from VALUE_ONLY only adds a candidate; it cannot hide one.
Each candidate that is independent of the order is listed with a reason in
scripts/printf-order-allow.txt, keyed by a hash of the call's text, so editing
a row makes it a candidate again.

A `void` function that a file defines as `name(..., const char *format, ...)`,
its format parameter named `format` or `fmt`, is treated like printf in that
file, with its format at that position.

Not covered: unsequenced calls inside one argument (`f() | g()`), the
arguments of other calls nested in a printf argument, and calls of any other
function that takes a format: one that returns a value, whose format parameter
has another name, or that another file (a header, say) defines.

    python3 -B scripts/printf-order.py              # check (lint:all runs this)
    python3 -B scripts/printf-order.py --list       # print every candidate
    python3 -B scripts/printf-order.py --self-test  # test the check itself
"""

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUESTS = Path("tests/guests")
ALLOW = Path("scripts/printf-order-allow.txt")

# Arguments before the format string.
PRINTF = {"printf": 0, "fprintf": 1, "dprintf": 1, "sprintf": 1, "snprintf": 2}
# Functions and macros whose result depends only on the values passed to them:
# they neither read nor change any other state, memory behind a pointer
# included. Only add a name that is so for every call.
VALUE_ONLY = frozenset(
    {
        "WIFEXITED",
        "WEXITSTATUS",
        "WIFSIGNALED",
        "WTERMSIG",
        "WIFSTOPPED",
        "WSTOPSIG",
        "WIFCONTINUED",
        "WCOREDUMP",
        "S_ISDIR",
        "S_ISREG",
        "S_ISLNK",
        "S_ISCHR",
        "S_ISBLK",
        "S_ISFIFO",
        "S_ISSOCK",
        "major",
        "minor",
        "makedev",
        "ntohs",
        "ntohl",
        "htons",
        "htonl",
        "abs",
        "labs",
        "llabs",
        "bswap_16",
        "bswap_32",
        "bswap_64",
        "__builtin_popcount",
        "__builtin_popcountl",
        "__builtin_popcountll",
        "__builtin_ctz",
        "__builtin_ctzl",
        "__builtin_ctzll",
        "__builtin_clz",
        "__builtin_clzl",
        "__builtin_clzll",
        "isprint",
        "isdigit",
        "isalpha",
        "isspace",
        "toupper",
        "tolower",
    }
)
# Words followed by "(" that are not calls.
NOT_CALLS = frozenset(
    {"sizeof", "_Alignof", "alignof", "__alignof__", "typeof", "__typeof__", "defined"}
)
# What makes an argument depend on the order: a call outside VALUE_ONLY, or errno.
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
ERRNO = re.compile(r"\berrno\b")
# A guest function whose own format string is passed on to a vprintf.
WRAPPER = re.compile(
    r"^(?:static\s+)?(?:inline\s+)?void\s+([A-Za-z_]\w*)\s*\(([^()]*)\bconst\s+char\s*\*\s*"
    r"(?:format|fmt)\s*,\s*\.\.\.\s*\)",
    re.M,
)


def blank(source):
    """Returns source with comments and the insides of string and character literals blanked.

    Offsets and newlines stay where they were.
    """
    out = list(source)
    i, n = 0, len(source)
    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            end = n if end < 0 else end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
        elif source[i] in "\"'":
            quote, end = source[i], i + 1
            while end < n and source[end] != quote:
                end += 2 if source[end] == "\\" else 1
            for k in range(i + 1, min(end, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = end + 1
            continue
        else:
            i += 1
            continue
        for k in range(i, end):
            if out[k] != "\n":
                out[k] = " "
        i = end
    return "".join(out)


def arguments(text, start):
    """Splits the argument list that starts after an opening parenthesis at start.

    Returns the (begin, end) offsets of each argument and the offset of the
    closing parenthesis.
    """
    depth, begin, spans = 0, start, []
    for i in range(start, len(text)):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                spans.append((begin, i))
                return spans, i
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((begin, i))
            begin = i + 1
    raise ValueError(f"unclosed call at offset {start}")


def wrappers(text):
    """Returns the printf-like functions a file defines, with their format's position."""
    found = {}
    for match in WRAPPER.finditer(text):
        before = match.group(2).strip()
        found[match.group(1)] = before.count(",") + (1 if before else 0)
    return found


def order_sensitive(text, begin, end):
    """Whether an argument calls something outside VALUE_ONLY or reads errno."""
    for match in CALL.finditer(text, begin, end):
        name = match.group(1)
        if name not in VALUE_ONLY and name not in NOT_CALLS:
            return True
    return bool(ERRNO.search(text, begin, end))


def fingerprint(path, statement):
    normal = " ".join(statement.split())
    return hashlib.sha256(f"{path}\n{normal}".encode()).hexdigest()[:16]


def label(source, begin, end):
    """The call's first string literal, shortened, to name it in messages."""
    match = re.search(r'"((?:[^"\\]|\\.)*)"', source[begin:end])
    text = match.group(1) if match else source[begin:end]
    text = " ".join(text.replace("\\n", " ").split())
    return text[:60]


def candidates(path, source):
    """Yields (line, fingerprint, label, statement) for each order-sensitive call."""
    text = blank(source)
    formats = dict(PRINTF)
    formats.update(wrappers(text))
    names = "|".join(sorted(formats, key=len, reverse=True))
    for match in re.finditer(rf"\b({names})\s*\(", text):
        # Skip the wrapper's own definition and prototypes.
        line_start = text.rfind("\n", 0, match.start()) + 1
        if re.fullmatch(
            r"\s*(?:static\s+)?(?:inline\s+)?void\s+", text[line_start : match.start()]
        ):
            continue
        spans, close = arguments(text, match.end())
        rest = spans[formats[match.group(1)] + 1 :]
        if sum(order_sensitive(text, b, e) for b, e in rest) < 2:
            continue
        statement = source[match.start() : close + 1]
        yield (
            source.count("\n", 0, match.start()) + 1,
            fingerprint(path, statement),
            label(source, match.start(), close + 1),
            statement,
        )


def scan(root):
    found = []
    for path in sorted((root / GUESTS).rglob("*")):
        if path.suffix not in (".c", ".h") or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        source = path.read_text(encoding="utf-8", errors="replace")
        found.extend((relative, *row) for row in candidates(relative, source))
    return found


def load_allow(text):
    """Parses the allow file: reason codes, then `path fingerprint code | label` lines.

    A call whose text appears several times in one file is listed once for each.
    """
    reasons, entries, errors = {}, {}, []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or (line.startswith("#") and not line.startswith("#:")):
            continue
        if line.startswith("#:"):
            code, _, meaning = line[2:].strip().partition(" ")
            reasons[code] = meaning.strip()
            continue
        fields, _, _ = line.partition(" | ")
        parts = fields.split()
        if len(parts) != 3:
            errors.append(f"{ALLOW}:{number}: expected `path fingerprint reason | label`")
            continue
        path, digest, code = parts
        if code not in reasons:
            errors.append(f"{ALLOW}:{number}: unknown reason {code!r}")
        entries.setdefault((path, digest), []).append(number)
    return reasons, entries, errors


def check(found, allow_text):
    _, entries, errors = load_allow(allow_text)
    left = {key: list(numbers) for key, numbers in entries.items()}
    for path, line, digest, name, _ in found:
        if left.get((path, digest)):
            left[(path, digest)].pop(0)
            continue
        errors.append(
            f"{path}:{line}: two or more arguments of this call may depend on the order in which "
            f'they run ("{name}"). Run them in the label\'s order first, or list it in {ALLOW} as '
            f"`{path} {digest} <reason> | {name}`"
        )
    for number in sorted(n for numbers in left.values() for n in numbers):
        errors.append(f"{ALLOW}:{number}: no such call any more; remove the line")
    return errors


def self_test():
    # The row #1548 fixed in fanotify.c, put back in today's file.
    fixed = (
        '    long wrote = e(write(fifo, "x", 1));\n'
        "    long got = e(read(fifo, &c, 1));\n"
        '    printf("fifo write=%ld read=%ld\\n", wrote, got);\n'
    )
    before = (
        '    printf("fifo write=%ld read=%ld\\n", e(write(fifo, "x", 1)), e(read(fifo, &c, 1)));\n'
    )
    path = "tests/guests/processes/fanotify.c"
    source = (ROOT / path).read_text(encoding="utf-8")
    if fixed not in source:
        raise AssertionError(f"{path} no longer has #1548's fifo row; update self_test")
    clean = list(candidates(path, source))
    reverted = list(candidates(path, source.replace(fixed, before, 1)))
    new = [row for row in reverted if row[1] not in {r[1] for r in clean}]
    assert [row[2] for row in new] == ["fifo write=%ld read=%ld"], new

    def flagged(code):
        return [row[2] for row in candidates("t.c", code)]

    # #1550's mount row: umount2 and access, no name list needed.
    assert flagged(
        'f(){printf("umount=%d gone=%d\\n", r(umount2(d, 0)), access(v, 0) ? errno : 0);}'
    )
    # A call and a later errno read.
    assert flagged('f(){printf("x=%d errno=%d", close(3), errno);}')
    # Value-only macros and plain variables are not candidates.
    assert not flagged('f(){printf("%d %d", WEXITSTATUS(s), WTERMSIG(s));}')
    assert not flagged('f(){printf("%d %d %d", a, b, close(3));}')
    # One argument whose calls nest is not a candidate.
    assert not flagged('f(){printf("%d", e(write(1, "", 0)));}')
    # Calls inside strings and comments are not arguments.
    assert not flagged('f(){printf("a(b) %d %s", x /* g(), h() */, "c(), d()");}')
    # snprintf's buffer and size come before its format.
    assert not flagged('f(){snprintf(buf, size(b), "%d", g());}')
    assert flagged('f(){snprintf(buf, n, "%d %d", g(), h());}')
    # A guest wrapper with a format, and its definition is not a call.
    wrapper = (
        "static void say(const char *format, ...) {\n"
        "    va_list a; va_start(a, format); vprintf(format, a); va_end(a);\n}\n"
        'void f(void) { say("%d %d\\n", g(), h()); }\n'
    )
    assert flagged(wrapper) == ["%d %d"], flagged(wrapper)
    # The allow file: a listed row passes, an unlisted one fails, a stale one fails.
    found = [("t.c", 1, "aaaa", "x", ""), ("t.c", 2, "bbbb", "y", "")]
    allow = (
        "#: separate Calls on different objects.\nt.c aaaa separate | x\nt.c cccc separate | z\n"
    )
    errors = check(found, allow)
    assert len(errors) == 2 and "t.c:2:" in errors[0] and "no such call" in errors[1], errors
    assert check(found[:1], "t.c aaaa nope | x\n")[0].endswith("unknown reason 'nope'")
    # The same call twice in a file needs two lines.
    twice = [found[0], ("t.c", 5, "aaaa", "x", "")]
    allow = "#: reads Only reads.\nt.c aaaa reads | x\n"
    assert check(twice, allow) and not check(twice, allow + "t.c aaaa reads | x\n")
    # Today's tree passes.
    errors = check(scan(ROOT), (ROOT / ALLOW).read_text(encoding="utf-8"))
    assert not errors, "\n".join(errors)
    print("printf-order self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--list", action="store_true", help="print every candidate")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    found = scan(ROOT)
    if args.list:
        for path, line, digest, name, statement in found:
            print(f"{path}:{line}\t{digest}\t{name}\t{' '.join(statement.split())}")
        return 0
    errors = check(found, (ROOT / ALLOW).read_text(encoding="utf-8"))
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f"printf-order: {len(found)} candidates, all listed with a reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())
