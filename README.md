# Can you detect a web shell before it reaches the database?

An attacker uploads a script to a web app, reads the database password from a config file and queries the database. I built a detector for that chain, attacked it, and then tested whether hardening the app works better.

**It does.** The script usually connected to the database within 10 milliseconds of the first request that could raise an alert. Two configuration changes stopped every attack that relied on planting code.

> **Scope:** tested on PHP-FPM and Postgres with recorded lab traffic. Not tuned for production.

## Results

| | Simple rule | This detector |
|---|---|---|
| Attacks caught, opcache on | 7 of 16 | **13 of 16** |
| Attacks caught, opcache off | 13 of 16 | **14 of 16** |
| False alarms, opcache on | **0 of 4** | 2 of 4 |
| False alarms, opcache off | 3 of 4 | **2 of 4** |

The simple rule is "script written, then config read, then database query, within 10 minutes", across the whole web service. "Caught" means a ticket or a page. My two false alarms are a plugin install, which raises a ticket, and a self-update, which pages someone. Four harmless scenarios can't tell me how often that would happen on a real site.

| After hardening | Result |
|---|---|
| 14 attacks that plant or change code | All stopped |
| Stolen password, SQL injection | Still work |
| Installing a plugin from the admin page | Stops working too |

## What I found

1. **There is almost no time to respond.** I ran the plain attack ten times in each mode. The script connected to the database 3 to 11 ms after the first `high` alert with opcache on (median 5), and 5 to 75 ms after it with opcache off (median 8). These are gaps in the recordings. A live alert would arrive later still.
2. **The simple rule depends on a cache setting.** With PHP's opcache off, every normal request reads the config and queries the database, so plugin installs and template caching set it off. With opcache on, those false alarms go away and so do six of the attacks it caught.
3. **"Same process" is luck.** PHP-FPM spreads requests over a pool of workers. Grouping by process misses the same steps when they land on different workers. This detector follows the written file instead.
4. **Speed should set the response, not decide whether to alert.** Any time window can be waited out. The detector remembers a written file for 30 days and uses speed only to choose the response.
5. **Opcache hides plugins.** Once PHP has cached a plugin it stops opening the file. The detector remembers which page loaded it and keeps watching that page. A plugin that loads on one page and acts on another is still missed.

## Attacking my own work

I went back over the finished detector and hardening looking for ways through. These worked, and each is now fixed and has a test:

| Attack | What it did | Fix |
|---|---|---|
| Name the upload `a+b.php` or `a.php.php` | Cut a `critical` to a ticket. The log parser misread the name | Read the name by its length in the FastCGI data, so any character is safe |
| Put a newline in the name | **Got past the nginx rule and ran.** `.` doesn't match a newline in the regex | Match the folder first, then the extension |
| Reuse the app's own query with `LIMIT 1000000` | No alert. I had stripped out every number | Keep row limits when comparing queries |
| Sleep for two minutes before the query | No alert, only a sensor gap | A request that ran a new script no longer expires while its worker is busy |

What still gets through is in the [design decisions](docs/design-decisions.md#attacking-the-detector).

## Run it

You only need Python 3.10 or later. The captured telemetry is included.

```
python evaluate.py
python evaluate.py -v
python -m unittest
```

`-v` prints each alert with its timeline. The tests check which file triggered the alert, the order of events and what the detector told me to do.

`evaluate.py` exits with 1 on a mismatch. A recording has to show the 403 or the failed write to count as stopped.

To record the telemetry again you need Docker. Run these from the project folder. They replace the recordings for that mode.

```
python lab/capture.py opcache_on
python lab/capture.py opcache_off
python lab/capture.py hardened
```

The timing runs are separate. Run them one mode at a time, because a busy machine skews them.

```
python lab/capture.py opcache_on timing
python lab/capture.py opcache_off timing
```

To record only some scenarios, add their names, for example `python lab/capture.py opcache_on plugin_cached`.

**The lab app is vulnerable on purpose.** It only listens on localhost, and its containers are removed after each run. The "attack" scripts are harmless stand-ins: they perform fixed actions, accept no commands and return no data.

## How it works

```
PHP-FPM calls ─┐                 ┌─ naive.py  ─┐
               ├─ normalize.py ──┤             ├─ evaluate.py ── expected.tsv
Postgres log ──┘                 └─ detect.py ─┘
```

| Part | Job |
|---|---|
| `lab/` | nginx, PHP-FPM with four workers, and Postgres. Records system calls with strace, plus the database's statement log |
| `detector/normalize.py` | Turns raw logs into simple events. This is the only file to replace for another sensor |
| `detector/naive.py` | The obvious rule, for comparison |
| `detector/detect.py` | The detector |
| `evaluate.py` | Runs both on every scenario and checks the results |
| `docs/design-decisions.md` | Why it's built this way, how to evade it, and what's untested |

| Alert level | Meaning | Response |
|---|---|---|
| `log` | No ticket or page. This includes runs where the detector saw nothing | None |
| `review` | The app included a new script that did something unusual | Ticket |
| `high` | Someone requested a newly written script directly, or an address that isn't the app used its database account | Page a human. Block the script's path, or rotate the password and block the client |
| `critical` | A directly requested new script also read the credentials or ran an unusual query | Isolate the app and rotate the database password |

For the trade-offs and the cases I missed, see the [design decisions](docs/design-decisions.md).

## New to web security?

[The note in the photo pile](docs/explainer.html) tells the same story with pictures. Download the file and open it in a browser.

## Next

- [ ] Link cached plugins that act on a different page from the one that loaded them
- [ ] Record the stolen password being used from a separate machine
- [ ] Replace strace with a sensor that could run in production (Falco or Tetragon)
- [ ] Test with a real CMS and real plugin updates
- [ ] Support persistent database connections
- [ ] Check written files against the vendor's release hashes, to quiet self-updates
