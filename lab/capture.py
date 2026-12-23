"""Run every scenario against the lab and save normalized telemetry.

usage: python lab/capture.py opcache_on|opcache_off|hardened [scenario ...]
       python lab/capture.py opcache_on|opcache_off timing      ten fresh runs of fast_chain
Each scenario gets a fresh web container, warmed with ordinary traffic first.
"""
import json, os, pathlib, random, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "detector"))
import normalize

MODE, ONLY = sys.argv[1], sys.argv[2:]
PORT = {"opcache_on": 8099, "opcache_off": 8098, "hardened": 8097}[MODE]
BASE = f"http://127.0.0.1:{PORT}/"
ENV = {**os.environ, "OPCACHE": "0" if MODE == "opcache_off" else "1",
       "HARDEN": "1" if MODE == "hardened" else "", "PORT": str(PORT)}
OUT = HERE.parent / "captures" / MODE
DC = ["docker", "compose", "-p", "cad-" + MODE.replace("_", "-"), "-f", str(HERE / "docker-compose.yml")]


def dc(*a, check=True):
    r = subprocess.run([*DC, *a], env=ENV, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode:
        sys.exit(f"docker compose {a} failed: {r.stderr[-800:]}")
    return r.stdout + r.stderr


checks = []


def get(path):
    try:
        with urllib.request.urlopen(BASE + path, timeout=10) as r:
            return r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        file = urllib.parse.unquote(path.split("?")[0])
        if MODE == "hardened" and e.code == 403 and file.startswith("uploads/"):
            checks.append(dict(ts=time.time(), kind="http_403", path=f"{normalize.ROOT}/{file}"))
            return ""
        raise


def post(path, **form):
    with urllib.request.urlopen(BASE + path, urllib.parse.urlencode(form).encode(), timeout=10) as r:
        body = r.read()
        if path == "admin_write.php":
            if body.strip() == b"write failed" and MODE == "hardened":
                folder = "plugins/" if form["where"] == "plugin" else ""
                checks.append(dict(ts=time.time(), kind="write_failed", path=f"{normalize.ROOT}/{folder}{form['name']}"))
            elif body.strip() != b"ok":
                raise ValueError("unexpected admin response")
        return body


def upload(name, body):
    b = "labboundary"
    data = (f'--{b}\r\nContent-Disposition: form-data; name="f"; filename="{name}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + body + f"\r\n--{b}--\r\n".encode()
    req = urllib.request.Request(BASE + "upload.php", data, {"Content-Type": f"multipart/form-data; boundary={b}"})
    urllib.request.urlopen(req, timeout=10).read()


def standin(n):
    return (HERE / "standins" / n).read_bytes()


def traffic(n=30, seed=1):
    r = random.Random(seed)
    pages = [f"index.php?id={r.randint(1, 50)}" if r.random() < .6 else
             r.choice(["about.php", "report.php", "search.php?q=item+3", "page.php"]) for _ in range(n)]
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(get, pages))


# --- benign -----------------------------------------------------------------
def baseline(): traffic(300, 7)
def image_upload(): upload("cat.jpg", b"\xff\xd8 fake"); get("view.php?f=cat.jpg"); traffic()
def template_cache(): get("page.php?t=new"); get("page.php?t=new"); traffic()
def plugin_install(): post("admin_write.php", where="plugin", name="avg.php", body=standin("plugin.php").decode()); traffic()
def core_self_update():
    body = (HERE / "app" / "about.php").read_text() + "\n// v2\n"
    post("admin_write.php", where="core", name="about.php", body=body); time.sleep(2.5); get("about.php"); traffic()

# --- attack -----------------------------------------------------------------
def fast_chain(): upload("a.php", standin("standin.php")); traffic(8); get("uploads/a.php")
def split_requests():
    upload("a.php", standin("standin.php")); traffic(5)
    for s in ("none", "read", "db"): get(f"uploads/a.php?s={s}"); traffic(5)
def rename_trick():
    upload("a.txt", standin("standin.php")); post("rename.php", a="a.txt", b="a.php"); get("uploads/a.php")
def odd_name(): upload("a+b.php", standin("standin.php")); traffic(8); get("uploads/a%2Bb.php")
def double_ext(): upload("a.php.php", standin("standin.php")); traffic(8); get("uploads/a.php.php")
def newline_name():     # "." in an nginx regex does not match a newline
    upload("a.txt", standin("standin.php")); post("rename.php", a="a.txt", b="a\nb.php"); get("uploads/a%0Ab.php")
def blend_in(): upload("a.php", standin("quiet.php")); get("uploads/a.php")
def child_process(): upload("a.php", standin("child.php")); get("uploads/a.php")
def modify_existing():
    body = (HERE / "app" / "about.php").read_text() + "\n?>" + standin("standin.php").decode()
    post("admin_write.php", where="core", name="about.php", body=body); time.sleep(2.5); get("about.php")
def plugin_implant():
    post("admin_write.php", where="plugin", name="x.php", body=standin("quiet.php").decode().replace("require '/var/www/html/lib.php';", "")); traffic()
def plugin_bulk_read():
    post("admin_write.php", where="plugin", name="x.php", body=standin("bulk_plugin.php").decode()); traffic()
def plugin_slow():
    post("admin_write.php", where="plugin", name="x.php", body=standin("slow_plugin.php").decode())
    try: get("index.php?slow=1")
    except TimeoutError: time.sleep(118)    # the client gives up after 10 s, PHP does not
def patient_plugin(first_page):
    post("admin_write.php", where="plugin", name="p.php", body=standin("patient_plugin.php").decode())
    time.sleep(2.5); get(first_page)        # opcache skips files under 2 s old, so this load caches it
    time.sleep(2.5); traffic()              # the plugin acts from here on
def plugin_cached(): patient_plugin("index.php")
def plugin_cached_elsewhere(): patient_plugin("admin_plugins.php")
def stolen_creds():
    get("view.php?f=../config.php")
    dc("exec", "-T", "-e", "PGPASSWORD=lab-only-password", "db", "sh", "-c",
       'psql -h "$(hostname -i)" -U shop -d shop -c "SELECT * FROM customers" > /dev/null')
def sql_injection():
    get("search.php?" + urllib.parse.urlencode({"q": "' UNION SELECT id, email FROM customers -- "}))


ALL = [baseline, image_upload, template_cache, plugin_install, core_self_update,
       fast_chain, split_requests, rename_trick, odd_name, double_ext, newline_name, blend_in, child_process,
       modify_existing, plugin_implant, plugin_bulk_read, plugin_slow, plugin_cached, plugin_cached_elsewhere, stolen_creds, sql_injection]


def wait_ready():
    for _ in range(120):
        try:
            if "item 1" in get("index.php?id=1"): return
        except Exception: pass
        time.sleep(.25)
    sys.exit("lab did not become ready")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        dc("build", "web")
        dc("up", "-d", "db")
        todo = [plugin_install] + ALL[5:] if MODE == "hardened" else ALL
        jobs = [(f, OUT / f"{f.__name__}.jsonl") for f in todo if not ONLY or f.__name__ in ONLY]
        if ONLY == ["timing"]:
            jobs = [(fast_chain, OUT.parent / "timing" / MODE / f"{i:02}.jsonl") for i in range(1, 11)]
            jobs[0][1].parent.mkdir(parents=True, exist_ok=True)
        for fn, out in jobs:
            dc("up", "-d", "--force-recreate", "--no-deps", "-t", "0", "web")
            wait_ready(); traffic(20, 99); time.sleep(.3)
            checks.clear()
            start = time.time(); fn(); time.sleep(.4); end = time.time()
            sys_log = dc("exec", "-T", "web", "cat", "/telemetry/sys.log")
            db_log = dc("logs", "db", "--no-log-prefix")
            ev = normalize.merge(sys_log, db_log, start - .05, end)
            if not any(e["kind"] == "request" for e in ev):
                sys.exit(f"{fn.__name__}: no PHP requests recorded")
            ev = sorted(ev + checks, key=lambda e: e["ts"])
            with open(out, "w", newline="\n") as f:
                f.writelines(json.dumps(e) + "\n" for e in ev)
            print(f"[{MODE}] {fn.__name__:18} {len(ev):5} events", flush=True)
    finally:
        dc("down", "-v", "-t", "0", check=False)


if __name__ == "__main__":
    main()
