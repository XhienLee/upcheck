# Upcheck

**A simple uptime monitor with a public status page. It tells you, by email, when your website goes down.**

Upcheck visits your websites every few minutes. If one stops answering, you get an email. Your customers can open a clean status page that shows what works today and how reliable each service was over the last 30 days.

No accounts, no tracking, no monthly fee. It is a small PHP program you run on your own hosting.

<p align="center">
  <img src="docs/desktop.png" alt="The Upcheck public status page" width="560">
  <img src="docs/phone.png" alt="The Upcheck public status page on a phone" width="200">
</p>

> **No ready-made website yet.** This is the code for the tool. To use it, someone runs it on a web host that supports PHP and sets up one scheduled job. If you are not technical, ask a friend or your hosting company, or follow "Run it" below.

## What is it good for?

- Finding out your site is down before your customers tell you
- Giving clients a status page to point to ("is it down for everyone?")
- Watching a shop, a booking page or an API from one small dashboard

## How to use it

1. Your host sets it up once (see "Run it").
2. Open **admin.php** and log in.
3. Press **Add a service**. Give it a name and an address like `example.com`.
   - Optionally add a word the page must contain (catches a site that answers but shows an error page).
4. Add your email under **Alerts**, and press **Send a test email**.
5. Share the front page of the site. It updates itself every minute.

## What you get

- A **green, yellow or red** bar for each of the last 30 days
- The share of checks that worked and how fast the site answered
- A list of recent problems and how long each lasted
- An email when something goes down **and** when it comes back. One slow answer won't wake you up: it takes 2 failed checks in a row.
- Optional **phone alerts** through ntfy, Telegram or Discord, set up in **admin.php** under Alerts. Press **Send a test push** after saving. If an alert could not be delivered the dashboard says so.

### Set up a phone alert
- **ntfy**: install the ntfy app, subscribe to a topic with a long random name, and enter that topic (or a full address for your own ntfy server).
- **Telegram**: talk to @BotFather to make a bot and copy its token, send your bot any message, then enter the token and your chat number. The token is stored on the server and never shown again.
- **Discord**: in a channel's Integrations settings make a webhook and paste its address.

Checks run in parallel, and pressing **Check now** while the scheduled run is working just tells you a check is already running.

## Is it safe? What can it not do?

- **It can only check what the internet can reach** from the server it runs on. It can't tell you if your site is slow in another country.
- Checks happen every few minutes, not every second. A short outage between checks can be missed.
- If the server running Upcheck goes down, so does your monitor. For serious uptime, run it on different hosting from the sites it watches.
- Emails come from the server's own mail. If they land in spam, set `UPCHECK_MAIL_FROM` to an address on your domain.
- The public page shows service **names** only, never addresses.
- It is not a security scanner. For that see [Sitecheck](https://github.com/XhienLee/sitecheck).

## Behind a proxy or CDN

By default the app trusts nobody about the visitor's address: it uses the connection's own address. If you sit behind Cloudflare, a load balancer or a reverse proxy, every visitor would otherwise look like the proxy and share one rate limit. Tell the app which proxies to believe:

```bash
KIT_TRUSTED_PROXY=203.0.113.10,198.51.100.0/24      # only proxies you control or use
KIT_FORWARDED_HEADER=X-Forwarded-For                 # or CF-Connecting-IP, if your CDN sets it
```

Only list real proxies: anyone else could fake the header. IPv6 visitors are grouped by their /64, since one person controls a whole /64. `kit.php` is a shared copy kept in the [phpkit](https://github.com/XhienLee/phpkit) repository; do not edit it here.

## Questions

**Does it cost anything?** No. It is free and open source.
**Who can see the admin?** Only someone with the admin password.
**How long is history kept?** 90 days.

---

## For developers

### How it works

- `lib.php` is the engine. `uc_check()` makes one request (up to 3 redirects, each re-checked), `uc_run_all()` runs every monitor, updates state and incidents, and sends alerts on **changes** only. `cron.php` is the command line entry point with a lock so runs never overlap.
- A monitor is up if the final status matches the expected one (or any 2xx or 3xx) and the optional keyword is in the first 256 KB of the body.
- `core.php` holds the shared basics: data folder, SQLite, CSRF, admin login (5 wrong tries per 15 minutes), rate limits and the page frame. No JavaScript anywhere, strict CSP.
- **SSRF:** addresses are resolved first and refused if private, loopback or link-local (unless `UPCHECK_ALLOW_PRIVATE=1`). Each request is pinned to the checked address, and redirect hops are re-checked. Only http and https are allowed.

### Run it

Needs PHP 8.1+ with `curl`, `pdo_sqlite`. On your own computer:

```bash
export UPCHECK_DATA_DIR=/tmp/upcheck-data
php admin-password.php
php -S 127.0.0.1:8800
```

Open <http://127.0.0.1:8800/admin.php>. For real hosting use Apache or nginx with PHP-FPM and **HTTPS**, keep `UPCHECK_DATA_DIR` **outside the web root** (the app refuses to run otherwise), and add a cron line:

```
*/5 * * * * php /path/to/upcheck/cron.php
```

| Setting (environment variable) | Default | Meaning |
|---|---|---|
| `UPCHECK_DATA_DIR` | `upcheck_data` next to the repo folder | Database, secret and admin password hash |
| `KIT_TRUSTED_PROXY` | none | Proxies whose visitor-address header to believe, if the site sits behind Cloudflare or a proxy (see Behind a proxy or CDN) |
| `KIT_FORWARDED_HEADER` | `X-Forwarded-For` | Header that holds the visitor address |
| `UPCHECK_FAILS_BEFORE_DOWN` | 2 | Failed checks in a row before a service is marked down |
| `UPCHECK_MAIL_FROM` | server default | From address for alert emails |
| `UPCHECK_ALLOW_PRIVATE` | off | `1` allows watching private addresses (internal tools) |

### Tests

```bash
php tests/run.php
```

42 checks: the engine against a local test site (up, error, slow, redirect, keyword), private-address refusals, state changes and one alert per change, 90-day cleanup, uptime maths, the public page (escaping, no addresses leaked) and the admin (login, CSRF, validation, brute-force limit, delete, cron).

## More tools

**Everyday tools** (small PHP programs you run on your own hosting)

| Tool | What it does |
|---|---|
| [Sitecheck](https://github.com/XhienLee/sitecheck) | Check a website's security and get a plain-English report |
| [Upcheck](https://github.com/XhienLee/upcheck) | Uptime monitor with a public status page and email alerts |
| [Formbox](https://github.com/XhienLee/formbox) | Contact forms for static websites, with spam filtering |
| [Clientbox](https://github.com/XhienLee/clientbox) | A private place to swap files with each client |

**The key family** (private tools with one key each, no accounts)

| Tool | What it does | Needs a server? |
|---|---|---|
| [Sealkey](https://github.com/XhienLee/sealkey) | Lock a file with a few words, open it later | No |
| [Stowkey](https://github.com/XhienLee/stowkey) | Private online file storage, one key | Yes (PHP) |
| [Sendkey](https://github.com/XhienLee/sendkey) | Send a file through a link that works once | Yes (PHP + SQLite) |
| [Dropkey](https://github.com/XhienLee/dropkey) | A link anyone can use to send *you* a file privately | Yes (PHP + SQLite) |
| [Stashkey](https://github.com/XhienLee/stashkey) | Private notes you open with 6 words | Yes (PHP + SQLite) |
| [Stampkey](https://github.com/XhienLee/stampkey) | Prove a file is yours and unchanged | No |

## Credits

Fonts: Bricolage Grotesque, DM Sans and DM Mono (SIL Open Font License 1.1, in `fonts/`). MIT licensed, free to use and change.
