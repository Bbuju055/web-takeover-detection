"""Artifact-anchored chain detector.

Anchor   a script file written by the web service itself. Rare, so cheap to remember.
Join     across workers on the file path; inside one request on PID + DB client port.
         A page that included a script stays linked to it: opcache hides later includes.
Evidence counts only if it is unusual for this app (learned from a clean baseline).
Tempo    never decides whether to alert. It decides how to respond.
"""
import re
from collections import deque
from dataclasses import dataclass, field

SCRIPT_EXT = (".php", ".phtml", ".phar", ".user.ini", ".htaccess")
CONFIG = ("/config.php",)
RARE = 0.05                 # seen in under 5% of baseline requests = unusual
COMPRESSED = 600            # seconds from file write to latest stage
MEMORY = 30 * 86400         # how long a written script stays suspect
HISTORY = 1000             # recent alerts to keep for display
DB_HOLD = 120               # wait this long for a DB client's socket (clock skew)
NUMBER = re.compile(r"\b(?:limit|first|next)\s+\d+\b|\b\d+\b")


def fingerprint(sql):
    sql = re.sub(r"'(?:[^']|'')*'", "?", sql.lower())
    # Keep row limits: LIMIT 20 and LIMIT 1000000 are not the same request for data.
    sql = NUMBER.sub(lambda m: "?" if m[0].isdigit() else m[0], sql)
    return re.sub(r"\s+", " ", sql).strip()


@dataclass
class Baseline:
    queries: set = field(default_factory=set)
    app_ips: set = field(default_factory=set)
    config_read_rate: float = 0.0
    db_rate: float = 0.0
    accounts: set = field(default_factory=set)

    @classmethod
    def learn(cls, events):
        events = list(events)
        active, config, db = {}, set(), set()
        queries, accounts, clients = set(), set(), set()
        n = 0
        for e in events:
            kind = e["kind"]
            if kind == "request":
                n += 1
                active[e["pid"]] = n
            elif kind == "read" and e["path"].endswith(CONFIG) and e["pid"] in active:
                config.add(active[e["pid"]])
            elif kind == "db_socket" and e["pid"] in active:
                clients.add(e["client"])
                db.add(active[e["pid"]])
        for e in events:
            if e["kind"] == "db_query" and e["client"] in clients:
                queries.add(fingerprint(e["sql"]))
                accounts.add(e["user"])
        if not n or not accounts:
            raise ValueError("baseline needs requests and matching database traffic")
        return cls(queries, {c.split(":")[0] for c in clients}, len(config) / n, len(db) / n, accounts)


@dataclass
class Request:
    script: str
    started: float
    chains: list = field(default_factory=list)      # written scripts this request ran, or may have
    ended: float | None = None                      # when its worker took the next request


@dataclass
class Chain:
    path: str
    written: float
    stages: dict = field(default_factory=dict)      # stage -> (ts, evidence)
    level: str = "log"
    query_time: float | None = None   # raw database clock


@dataclass
class Alert:
    ts: float
    level: str
    respond: str
    subject: str
    evidence: list


ORDER = ["log", "review", "high", "critical"]


class Detector:
    def __init__(self, baseline):
        self.b = baseline
        self.chains, self.requests, self.parent = {}, {}, {}
        self.included = {}                          # page -> written scripts it has included
        self.sockets, self.waiting = {}, []
        self.alerts, self.sensor_gaps = deque(maxlen=HISTORY), 0
        self.verdict = "log"
        self.reported = {}
        self.next_sweep = 0
        self.now = 0

    # -- helpers ----------------------------------------------------------
    def request_of(self, pid):
        r = self.parent.get(pid) or self.requests.get(pid)
        if r and self.tracked(r):
            return r

    def tracked(self, r):
        """A script can sleep for as long as it likes, so a request that ran one has no time limit."""
        return self.now - r.started <= DB_HOLD or any(self.live(c.path, self.now) is c for c in r.chains)

    def usable(self, socket):
        r, opened = socket
        if r and r.chains and self.tracked(r):
            opened = max(opened, self.now if r.ended is None else r.ended)
        return self.now - opened <= DB_HOLD

    def alert(self, a):
        self.alerts.append(a)
        self.verdict = max(self.verdict, a.level, key=ORDER.index)

    def stage(self, chain, name, ts, evidence):
        if self.live(chain.path, self.now) is not chain or name in chain.stages:
            return
        chain.stages[name] = (ts, evidence)
        s = chain.stages
        extra = ("credential read" in s) + ("unusual query" in s)
        if "requested directly" in s:
            level = "critical" if extra else "high"
        else:                                       # only ever included by app code
            level = "review" if extra else "log"
        if ORDER.index(level) > ORDER.index(chain.level):
            chain.level = level
            last = max(t for t, _ in s.values())
            fast = last - chain.written <= COMPRESSED
            respond = {"review": "ticket", "high": "block this path, page a human",
                       "critical": "isolate the app, rotate the DB password"}[level]
            if not fast:
                respond += ", then review everything since the write"
            self.alert(Alert(self.now, level, respond, chain.path,
                ["+0.000s written by web service"] +
                [f"+{t - chain.written:.3f}s {n}: {ev}" for n, (t, ev) in sorted(s.items(), key=lambda x: x[1][0])]))

    # -- events -----------------------------------------------------------
    def feed(self, e):
        ts, kind = e["ts"], e["kind"]
        self.flush(ts)
        getattr(self, "on_" + kind, lambda e: None)(e)

    def on_write(self, e):
        if not e["path"].endswith(SCRIPT_EXT):
            return
        old = self.chains.get(e["path"])
        new = self.chains[e["path"]] = Chain(e["path"], e["ts"])
        if not old:
            return
        # A script can rewrite its own file. Requests already running it stay linked to it.
        for r in {id(r): r for r in (*self.requests.values(), *self.parent.values())}.values():
            if old in r.chains and r.ended is None:
                r.chains[r.chains.index(old)] = new
                direct = r.script == new.path
                self.stage(new, "requested directly" if direct else "included by app", e["ts"],
                           r.script if direct else f"via {r.script}")
    on_rename = on_write

    def live(self, path, ts):
        c = self.chains.get(path)
        if c and ts - c.written > MEMORY:
            del self.chains[path]; c = None
        return c

    def on_request(self, e):
        self.parent.pop(e["pid"], None)
        if e["pid"] in self.requests:
            self.requests[e["pid"]].ended = e["ts"]
        r = self.requests[e["pid"]] = Request(e["script"], e["ts"])
        # Once opcache holds a file PHP stops opening it, so assume the page still includes it.
        r.chains = [c for p in self.included.get(e["script"], ()) if (c := self.live(p, e["ts"]))]
        c = self.live(e["script"], e["ts"])
        if c:
            r.chains.append(c)
            self.stage(c, "requested directly", e["ts"], e["script"])

    def on_read(self, e):
        r = self.request_of(e["pid"])
        if not r:
            return
        c = self.live(e["path"], e["ts"])
        if c and e["path"] != r.script:
            self.included.setdefault(r.script, set()).add(e["path"])
            if c not in r.chains:
                r.chains.append(c)
            self.stage(c, "included by app", e["ts"], f"via {r.script}")
        elif e["path"].endswith(CONFIG):
            in_child = e["pid"] in self.parent
            if in_child or self.b.config_read_rate < RARE:
                for c in r.chains:
                    self.stage(c, "credential read", e["ts"],
                               e["path"] + (" by a child process" if in_child else ""))

    def on_spawn(self, e):
        r = self.request_of(e["pid"])
        self.requests.pop(e["child"], None)         # PIDs get reused
        self.parent.pop(e["child"], None)
        if r:
            self.parent[e["child"]] = r

    def on_db_socket(self, e):
        # Bind the DB client port to the request that opened it, on the sensor's clock.
        self.sockets[e["client"]] = (self.request_of(e["pid"]), e["ts"])
        ready = [q for q in self.waiting if q["client"] == e["client"]]
        self.waiting = [q for q in self.waiting if q["client"] != e["client"]]
        for q in ready:
            self.on_db_query(q)

    def on_db_query(self, e):
        if e["user"] not in self.b.accounts:
            return
        socket = self.sockets.get(e["client"])
        if not socket or not self.usable(socket):
            self.waiting.append(e)
            return
        r, connected = socket
        if r and r.chains and fingerprint(e["sql"]) not in self.b.queries:
            for c in r.chains:
                # A query held for clock skew only becomes usable when its socket arrives.
                if "unusual query" in c.stages or self.live(c.path, self.now) is not c:
                    continue
                c.query_time = e["ts"]
                c.stages["DB socket"] = (connected, e["client"])
                self.stage(c, "unusual query", self.now, e["sql"][:90])

    def flush(self, now):
        if now < self.now:
            raise ValueError("events must be in timestamp order")
        self.now = now
        if now >= self.next_sweep:
            self.next_sweep = now + 60
            for path in list(self.chains):
                self.live(path, now)
            for page, paths in list(self.included.items()):
                paths.intersection_update(self.chains.keys())
                if not paths:
                    del self.included[page]
            for table in (self.requests, self.parent):
                for pid, r in list(table.items()):
                    if not self.tracked(r):
                        del table[pid]
            self.sockets = {k: v for k, v in self.sockets.items() if self.usable(v)}
            self.reported = {ip: t for ip, t in self.reported.items() if now - t <= DB_HOLD}
        late = [q for q in self.waiting if now - q["ts"] > DB_HOLD]
        self.waiting = [q for q in self.waiting if now - q["ts"] <= DB_HOLD]
        for q in late:
            ip = q["client"].split(":")[0]
            if ip in self.b.app_ips:
                self.sensor_gaps += 1               # our blind spot, not an attack
            elif ip not in self.reported:
                self.reported[ip] = now
                self.alert(Alert(now, "high", "rotate DB password, block client",
                    f"db login from {ip}", [f"account '{q['user']}' used by a host that is not the app: {q['sql'][:80]}"]))

    def run(self, events):
        for e in events:
            self.feed(e)
        while self.waiting:
            self.flush(self.waiting[0]["ts"] + DB_HOLD + 0.001)
        return list(self.alerts)
