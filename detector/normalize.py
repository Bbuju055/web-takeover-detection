"""Turn raw sensor output (strace, Postgres log) into one small event schema.

To use another sensor (Falco, Tetragon, auditd), replace this file only.
"""
import posixpath
import re

ROOT = "/var/www/html"
LINE = re.compile(r"^(\d+)\s+(\d+\.\d+) (.*)$")
RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
SCRIPT = re.compile(rb"\x0f(?:([\x00-\x7f])|([\x80-\xff].{3}))SCRIPT_FILENAME", re.S)
STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
OPENED = re.compile(r"= \d+<([^<>]+)>$")


def _raw(s):
    """Undo strace's escaping."""
    return s.encode("ascii", "replace").decode("unicode_escape").encode("latin-1")


def _path(s):
    return _raw(s).decode("utf-8", "surrogateescape")


def _script(call):
    """FastCGI sends each value with its length, so the file name can hold any character."""
    for s in STR.findall(call):
        data = _raw(s)
        m = SCRIPT.search(data)
        if m:
            size = m[1][0] if m[1] else int.from_bytes(m[2], "big") & 0x7FFFFFFF
            return posixpath.normpath(data[m.end():m.end() + size].decode("utf-8", "surrogateescape"))


def _calls(text):
    """Yield (pid, ts, call), joining calls strace split across two lines."""
    pending = {}
    for line in text.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        pid, ts, call = int(m[1]), float(m[2]), m[3]
        if call.endswith("<unfinished ...>"):
            pending[pid] = call[: -len("<unfinished ...>")]
            continue
        r = RESUMED.match(call)
        if r:
            call = pending.pop(pid, r[1] + "(") + r[2]
        yield pid, ts, call


def syscalls(text):
    for pid, ts, call in _calls(text):
        name = call.split("(", 1)[0]
        # The attacker picks file names, so look for flags and errors outside the quoted parts.
        bare = re.sub(r"<[^<>]*>", "", STR.sub("", call))
        ok = "= -1 E" not in bare
        if name == "read":
            script = _script(call) if "/run/php/fpm.sock" in call else None
            if script:
                yield dict(ts=ts, kind="request", pid=pid, script=script)
        elif name == "openat" and ok:
            m = OPENED.search(call)
            if m and m[1].startswith(ROOT + "/") and "O_DIRECTORY" not in bare:
                write = re.search(r"O_WRONLY|O_RDWR|O_CREAT", bare)
                yield dict(ts=ts, kind="write" if write else "read", pid=pid, path=_path(m[1]))
        elif name.startswith("rename") and ok:
            paths = STR.findall(call)
            if len(paths) < 2:
                continue
            src, dst = map(_path, paths[:2])
            if dst.startswith(ROOT + "/"):
                yield dict(ts=ts, kind="rename", pid=pid, src=src, path=dst)
        elif name in ("clone", "clone3", "fork", "vfork") and ok:
            m = re.search(r"= (\d+)", call)
            if m:
                yield dict(ts=ts, kind="spawn", pid=pid, child=int(m[1]))
        elif name == "execve" and ok:
            yield dict(ts=ts, kind="exec", pid=pid, argv=STR.findall(call)[:6])
        elif name == "getsockname" and ok:
            m = re.search(r"TCP:\[([\d.]+):(\d+)->[\d.]+:5432\]", call)
            if m:
                yield dict(ts=ts, kind="db_socket", pid=pid, client=f"{m[1]}:{m[2]}")


def database(text):
    for line in text.splitlines():
        p = line.split("|", 4)
        if len(p) != 5:
            continue
        host = re.match(r"([\d.]+)\((\d+)\)", p[3])
        m = re.search(r"statement: (.*)$", p[4])
        if host and m and re.fullmatch(r"\d+(?:\.\d+)?", p[0]):
            yield dict(ts=float(p[0]), kind="db_query", client=f"{host[1]}:{host[2]}",
                       user=p[2], sql=m[1])


def merge(sys_text, db_text, start, end):
    ev = [e for e in (*syscalls(sys_text), *database(db_text)) if start <= e["ts"] <= end]
    return sorted(ev, key=lambda e: e["ts"])
