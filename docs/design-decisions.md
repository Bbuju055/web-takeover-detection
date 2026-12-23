# Design decisions

## The attack

| Step | What the sensor sees | MITRE ATT&CK |
|---|---|---|
| Plant a script | The web service writes or renames a script file | T1505.003 Web Shell |
| Run it | A request whose entry script is that file | T1505.003 |
| Read credentials | `config.php` is opened | T1552.001 Credentials In Files |
| Take data | A new kind of query on the app's database account | T1213.006 Databases |

The attacker can upload files and send any request. They don't have root and can't tamper with the sensor. If they get root on the host, this detector can no longer be trusted.

## Decisions

### 1. Start from the written file, not from a time window

The file write is the rarest of the signals, so it's the one worth remembering. Each written script stays suspect for 30 days, and I keep one record per file plus the pages that included it. I check the age on use and sweep old entries once a minute as events come in. Requests, child processes and sockets get two minutes, unless the request ran a written script. Then I keep it until its worker takes the next request, because a script can sleep for as long as it likes. I keep the last 1,000 alerts and the highest level reached in the run.

**Rejected:** a 10-minute window over all the signals. Waiting 6 hours beats it.
**Cost:** waiting longer than 30 days still works, as `wait_45_days` shows.

### 2. Join on the file path across workers, and on the PID within one request

The upload and the later request usually reach different workers, so a PID can't link them. The file path can. Inside a single request the PID is reliable, and child processes are traced back to the worker that started them.

**Rejected:** same PID for everything (depends on luck), and same host for everything (mixes in every other visitor's requests).

### 3. Link database queries by client port

The database log doesn't know about web workers, but it does record the client's IP and port. The sensor sees which worker opened that port. Matching the two ties a query to one request, and it still works when the database clock is 90 seconds off in either direction.

One of my timelines had a plugin running a query before the app had even included it. I'd used the time the connection opened for the query too. I now keep the time Postgres logged the statement separately. In the replay I can only raise an alert about the query once I've seen both events.

**Cost:** it assumes each request opens its own connection. With persistent connections or a pooler such as PgBouncer, queries could be tied to the wrong request or to none. The fix would be for the app to add a request ID to each query as a comment.

### 4. A signal counts only if it's unusual for this app

The detector learns from clean traffic how often requests read the config, and which query shapes the app uses. A config read counts only if fewer than 5% of normal requests do it, or if a child process did it.

I count each request once even if it opens the same file twice. I learn database accounts from queries I can tie to app sockets. Another account using the same database shouldn't page anyone. For query shapes I strip out quoted strings and numbers, but keep row limits. `LIMIT 20` and `LIMIT 1000000` ask for very different amounts of data. This is still a shortcut. Different queries can look alike, and two ways of writing the same query can look different.

**Cost:** if the baseline is recorded while an attacker is already inside, their activity looks normal. An app that lets users pick a page size will use limits the baseline hasn't seen. That only matters on a request that ran a new script.

### 5. Treat file names as attacker input

The attacker picks the upload's name, so the name can't be allowed to change what the sensor sees. FastCGI sends each value with its length. The parser uses that length instead of guessing where the name ends, and it looks for flags and errors only outside the quoted parts of a log line. I ran uploads named `a b.php`, `café.php`, `q".php`, `O_DIRECTORY.php`, `= -1 E.php`, `= 5<x>.php`, one with a newline and one with 120 letters. All eight raised `critical`, and all eight got a 403 from the hardened app.

### 6. Separate "requested directly" from "included by the app"

CMS plugins and template caches also write PHP files and then run them, but the app includes those from its own pages. A web shell is usually requested by its own URL. This keeps template caching silent and turns a plugin install into a ticket instead of a page.

**Cost:** an attacker who hides inside a plugin and copies normal queries is missed. See `plugin_implant`.

**Cached plugins:** the detector learns that a plugin ran by seeing its file opened. With opcache on, PHP stops opening the file once it's cached. By default it doesn't cache files less than 2 seconds old, and the first plugin scenarios finish within that time, so they hid the problem. In `plugin_cached`, the plugin does nothing unusual until it's cached. With opcache on, PHP opened its file once and it then ran its query 18 times. The first version of the detector missed it.

PHP still has to open a file once to compile it. So the detector now remembers which page included the script, and treats later requests to that page as if they include it too, for as long as the script stays suspect.

**Cost:** any unusual query or config read on that page raises a `review` ticket that names the script, even if something else caused it. If several new scripts are linked to the page, each one gets a ticket. And a plugin that first loads on one page and acts on another is still missed, as `plugin_cached_elsewhere` shows. Watching every page would catch that, but then any new query anywhere in the app would raise a ticket.

### 7. Speed decides the response

A chain that finishes within 10 minutes gets containment steps. A slower one gets the same steps, plus a review of everything since the file was written, because the attacker had time to do more.

Isolating the app needs `critical`. A harmless self-update can reach `high`, and taking a site down for that would teach people to switch the detector off.

## Attacking the detector

Each scenario was recorded in the lab unless marked "replay", which means an edited copy of `fast_chain`.

| Attacker's move | Result | Why |
|---|---|---|
| Spread the steps over several requests | critical | Linked by file path |
| Upload as `.txt`, then rename to `.php` | critical | Renames count as writes |
| Name the file `a+b.php`, `a.php.php` or with a newline | critical | The name is read by its length |
| Read the config from a child process | critical | Children are traced to the request |
| Add code to an existing page | critical | Overwriting counts as a write |
| Use only the app's own config loading and queries | high | Requesting the new file directly is enough |
| Use the stolen password from outside the app (tested from the database container, not a separate machine) | high | No app worker owns that connection |
| Wait 6 hours (replay) | critical | No short window |
| Socket events lost (replay) | critical or high | Falls back to the other evidence and counts the gap |
| Wait 45 days (replay) | **missed** | Past the 30-day memory |
| Hide in a plugin and behave normally | **missed** | Looks the same as a real plugin |
| Plugin reuses an app query with a much bigger `LIMIT` | review | Row limits are part of the query shape |
| Plugin sleeps for 125 seconds, then queries | review | The request is kept while its worker is busy |
| Plugin rewrites its own file on each run (replay) | review | Running requests move to the new record |
| Plugin reads the table 20 rows at a time with the app's own query and `OFFSET` (not run) | **missed** | Offsets change on normal pages too, so I ignore them |
| Wait until the plugin is cached by opcache | review | The page that first loaded it stays linked to it |
| Same, but act on a page that didn't load it first | **missed** (review with opcache off) | Nothing links that page to the plugin |
| SQL injection, no file written | **missed** | The query is new to the baseline, but the detector only judges queries linked to a written file |

**Known false alarm:** a CMS that updates its own files through the web server raises `high` when an updated page is next requested. Checking the file against the vendor's published hashes should fix that.

## Prevention

In `fast_chain`, the first request for the new script is enough to raise `high`. I ran it ten times in each mode, one at a time, on a laptop that was also running other containers.

| | Fastest | Median | Slowest |
|---|---|---|---|
| Opcache on | 3 ms | 5 ms | 11 ms |
| Opcache off | 5 ms | 8 ms | 75 ms |

That is the gap between the request and the database connection. I haven't timed collection, delivery or a response, which can only make it worse.

So I tried two changes.

1. Inside the web root, the web user can write only to the upload and cache folders.
2. nginx refuses direct requests for PHP in the upload, cache and plugin folders. PHP can still include a compiled template from the cache.

My first nginx rule was `^/(uploads|plugins|cache)/.*\.php$`. A file renamed to `a<newline>b.php` got past it and ran, because `.` doesn't match a newline. The rule now matches the folder, then checks the extension inside it.

| Attack | What I saw after hardening |
|---|---|
| Eight attacks that request an uploaded script | nginx returned 403 on all ten requests |
| Six attacks that change a page or add a plugin | All six writes failed |
| Stolen credentials | Customer query logged |
| SQL injection | Customer query logged |

Why ten refusals for eight attacks? In `split_requests` I requested the script three times. I check for all three 403s. For the other six attacks I check that the write failed. An empty recording used to count as a block.

**Cost:** installing plugins from the admin page stops working too, so updates have to go through a deployment pipeline.

What remains needs different defences:

- **Stolen credentials:** only accept database connections from the app's hosts, and use short-lived credentials.
- **SQL injection:** use parameterised queries, and give the app a database account that can't read tables it doesn't need.

If I could do only one thing, I'd harden the app first. The detector covers apps that can't be hardened yet, and shows when hardening has slipped.

## What this doesn't show

- **False-alarm rate.** Four harmless scenarios in a toy app can't give one. That needs weeks of traffic from a real app.
- **Live performance.** `python benchmark.py` times 11 passes over the two baselines and 40 scenarios already in memory. It reports the median and measures peak Python allocations in a separate pass. Each scenario starts fresh. That leaves out collection, parsing, delivery and what happens after weeks of traffic.
- **Other stacks.** Only PHP-FPM with Postgres was tested. The file and PID logic would need rework for apps that handle many requests in one process, such as Node.js or Java.
- **Untested evasions:** including an uploaded file that has a harmless extension, `.user.ini` and `.htaccess` tricks (the detector watches for the write, but no scenario covers it), flooding the detector with thousands of files, and code that runs only in memory.
