"""Turn raw sensor output (strace, Postgres log) into one small event schema.

To use another sensor (Falco, Tetragon, auditd), replace this file only.
"""
import posixpath
import re

ROOT = "/var/www/html"
LINE = re.compile(r"^(\d+)\s+(\d+\.\d+) (.*)$")
RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
SCRIPT = re.compile(r"SCRIPT_FILENAME(/[\w./-]+?\.php)")
STR = re.compile(r'"((?:[^"\\]|\\.)*)"')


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
        ok = not re.search(r"= -1 E", call)
        if name == "read":
            m = SCRIPT.search(call)
            if m and "/run/php/fpm.sock" in call:
                yield dict(ts=ts, kind="request", pid=pid, script=posixpath.normpath(m[1]))
        elif name == "openat" and ok:
            m = re.search(r"= \d+<([^>]+)>", call)
            if m and m[1].startswith(ROOT + "/") and "O_DIRECTORY" not in call:
                write = re.search(r"O_WRONLY|O_RDWR|O_CREAT", call)
                yield dict(ts=ts, kind="write" if write else "read", pid=pid, path=m[1])
        elif name.startswith("rename") and ok:
            paths = STR.findall(call)
            if len(paths) < 2:
                continue
            src, dst = paths[:2]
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
