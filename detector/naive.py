"""The rule as first asked for: script written, then config read, then DB query,
all within WINDOW seconds. Grouped by worker PID, or by the whole web service."""

WINDOW = 600


def detect(events, by):
    sock_pid = {e["client"]: e["pid"] for e in events if e["kind"] == "db_socket"}
    state = {}
    for e in events:
        pid = sock_pid.get(e.get("client")) if e["kind"] == "db_query" else e.get("pid")
        if pid is None:
            continue
        s = state.setdefault(pid if by == "pid" else "service", {})
        if e["kind"] in ("write", "rename") and e["path"].endswith(".php"):
            s.clear(); s["write"] = e["ts"]
        elif e["kind"] == "read" and e["path"].endswith("/config.php") and "write" in s:
            s.setdefault("read", e["ts"])
        elif e["kind"] == "db_query" and "read" in s and e["ts"] - s["write"] <= WINDOW:
            return True
    return False
