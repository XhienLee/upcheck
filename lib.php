<?php
declare(strict_types=1);
require_once __DIR__ . '/core.php';

const UC_KEEP_DAYS = 90;

function uc_schema(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS monitors (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, expect INTEGER NOT NULL DEFAULT 0, keyword TEXT NOT NULL DEFAULT "",
        timeout INTEGER NOT NULL DEFAULT 10, created INTEGER NOT NULL, state TEXT NOT NULL DEFAULT "unknown", since INTEGER, fails INTEGER NOT NULL DEFAULT 0,
        last_ms INTEGER, last_at INTEGER)');
    $db->exec('CREATE TABLE IF NOT EXISTS checks (monitor INTEGER NOT NULL, at INTEGER NOT NULL, ok INTEGER NOT NULL, ms INTEGER, status INTEGER, err TEXT)');
    $db->exec('CREATE INDEX IF NOT EXISTS checks_idx ON checks (monitor, at)');
    $db->exec('CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, monitor INTEGER NOT NULL, started INTEGER NOT NULL, ended INTEGER, reason TEXT)');
}

/** Takes the "one run at a time" lock. Returns the lock to hold until finished, or null when another run is going. */
function uc_try_lock() {
    $f = fopen(uc_data_dir() . '/cron.lock', 'c');
    return $f && flock($f, LOCK_EX | LOCK_NB) ? $f : null;
}

function uc_allow_private(): bool { return uc_env('UPCHECK_ALLOW_PRIVATE') === '1'; }

function uc_public_ip(string $ip): bool { return kit_public_ip($ip); }

function uc_clean_url(string $url): string {
    $url = trim($url);
    if (!preg_match('#^https?://#i', $url)) $url = 'https://' . $url;
    $p = parse_url($url);
    if ($p === false || empty($p['host']) || isset($p['user']) || isset($p['pass'])) return 'That does not look like a website address.';
    if (!in_array(strtolower($p['scheme']), ['http', 'https'], true)) return 'Only http and https addresses can be watched.';
    if (strlen($url) > 500) return 'That address is too long.';
    $ips = uc_resolve(strtolower($p['host']));
    if (is_string($ips)) return $ips;
    return $url;
}

function uc_resolve(string $host): array|string {
    $host = trim($host, '[]');
    if (filter_var($host, FILTER_VALIDATE_IP)) $ips = [$host];
    else {
        $ips = [];
        foreach (@dns_get_record($host, DNS_A | DNS_AAAA) ?: [] as $r) $ips[] = $r['ip'] ?? $r['ipv6'] ?? null;
        $ips = array_values(array_filter(array_unique($ips)));
    }
    if (!$ips) return 'We could not find that website.';
    if (!uc_allow_private()) foreach ($ips as $ip) if (!uc_public_ip($ip)) return 'That address points to a private network. Set UPCHECK_ALLOW_PRIVATE=1 to watch private addresses.';
    return $ips;
}

/** Checks one monitor. (Many at once: uc_check_many.) */
function uc_check(array $m): array { return uc_check_many([$m])[0]; }

/** Starts the next request for a monitor's state. Returns the curl handle, or null when it already has an answer. */
function uc_hop_start(stdClass $st): ?CurlHandle {
    $p = parse_url($st->url);
    $host = strtolower($p['host'] ?? '');
    $ips = uc_resolve($host);
    if (is_string($ips)) { $st->res['err'] = $ips; return null; }
    $scheme = strtolower($p['scheme'] ?? 'http');
    $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
    $ip = $ips[0];
    $st->headers = []; $st->body = '';
    $c = curl_init($st->url);
    curl_setopt_array($c, [
        CURLOPT_RESOLVE => ["$host:$port:" . (str_contains($ip, ':') ? "[$ip]" : $ip)],
        CURLOPT_FOLLOWLOCATION => false, CURLOPT_FORBID_REUSE => true, CURLOPT_FRESH_CONNECT => true, CURLOPT_TIMEOUT => $st->timeout, CURLOPT_CONNECTTIMEOUT => min(5, $st->timeout),
        CURLOPT_USERAGENT => 'Upcheck/1.0 (uptime monitor)', CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_HTTPHEADER => ['Accept-Encoding: identity'],
        CURLOPT_HEADERFUNCTION => function ($c, $l) use ($st) { if (($i = strpos($l, ':')) > 0) $st->headers[strtolower(substr($l, 0, $i))] = trim(substr($l, $i + 1)); return strlen($l); },
        CURLOPT_WRITEFUNCTION => function ($c, $d) use ($st) { $st->body .= $d; return strlen($st->body) > 262144 ? -1 : strlen($d); },
    ]);
    return $c;
}

/** Looks at a finished request. Returns true when the monitor needs another request (a redirect), false when it is done. */
function uc_hop_done(stdClass $st, int $errno, int $status, string $error): bool {
    if ($errno && $errno !== 23) { $st->res['err'] = $errno === 28 ? 'Timed out after ' . $st->timeout . ' seconds' : ($errno === 60 ? 'The security certificate is not valid' : 'Could not connect (' . $error . ')'); return false; }
    if ($status >= 300 && $status < 400 && isset($st->headers['location']) && $st->hop < 3) {
        $st->url = uc_absolute($st->url, $st->headers['location']);
        $st->hop++;
        return true;
    }
    $st->res['status'] = $status;
    $want = (int) $st->m['expect'];
    $statusOk = $want > 0 ? $status === $want : ($status >= 200 && $status < 400);
    if (!$statusOk) $st->res['err'] = "Answered with status $status";
    elseif ($st->m['keyword'] !== '' && stripos($st->body, $st->m['keyword']) === false) $st->res['err'] = 'The page does not contain "' . $st->m['keyword'] . '"';
    else $st->res['ok'] = true;
    return false;
}

/**
 * Checks several monitors at the same time (up to $parallel at once), so one slow or dead site does not hold up the rest.
 * Returns the results in the same order as the input list.
 */
function uc_check_many(array $monitors, int $parallel = 10): array {
    $states = [];
    foreach (array_values($monitors) as $i => $m) {
        $states[$i] = (object) ['m' => $m, 'url' => $m['url'], 'hop' => 0, 'start' => microtime(true), 'timeout' => max(2, min(30, (int) $m['timeout'])),
            'res' => ['ok' => false, 'ms' => 0, 'status' => 0, 'err' => ''], 'headers' => [], 'body' => ''];
    }
    $mh = curl_multi_init();
    $queue = array_keys($states);
    $running = []; // handle id => [handle, state index]
    $launch = function (int $i) use (&$running, $mh, $states): void {
        $c = uc_hop_start($states[$i]);
        if ($c === null) { $states[$i]->res['ms'] = (int) round((microtime(true) - $states[$i]->start) * 1000); return; }
        curl_multi_add_handle($mh, $c);
        $running[spl_object_id($c)] = [$c, $i];
    };
    do {
        while ($queue && count($running) < max(1, $parallel)) $launch(array_shift($queue));
        if (!$running) break;
        curl_multi_exec($mh, $still);
        if (curl_multi_select($mh, 0.5) === -1) usleep(20000);
        while ($info = curl_multi_info_read($mh)) {
            [$c, $i] = $running[spl_object_id($info['handle'])];
            $st = $states[$i];
            $again = uc_hop_done($st, (int) $info['result'], (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE), curl_error($c));
            curl_multi_remove_handle($mh, $c);
            unset($running[spl_object_id($c)]);
            curl_close($c);
            if ($again) $launch($i);
            else $st->res['ms'] = (int) round((microtime(true) - $st->start) * 1000);
        }
    } while ($running || $queue);
    curl_multi_close($mh);
    $out = [];
    foreach ($states as $i => $st) $out[$i] = $st->res;
    return $out;
}

function uc_absolute(string $base, string $loc): string {
    if (preg_match('#^https?://#i', $loc)) return $loc;
    $p = parse_url($base);
    $origin = $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    if (str_starts_with($loc, '//')) return $p['scheme'] . ':' . $loc;
    if ($loc !== '' && $loc[0] === '/') return $origin . $loc;
    $dir = preg_replace('#/[^/]*$#', '/', $p['path'] ?? '/');
    return $origin . $dir . $loc;
}

// ---- push alerts: ntfy, Telegram or Discord, next to email ----

function uc_push_settings(): array {
    return ['kind' => uc_setting('push_kind', 'none'), 'url' => uc_setting('push_url'), 'token' => uc_setting('tg_token'), 'chat' => uc_setting('tg_chat')];
}

/** Returns '' when the settings for a push channel look right, otherwise a plain-English problem. */
function uc_push_problem(string $kind, string $url, string $token, string $chat): string {
    if ($kind === 'none') return '';
    if ($kind === 'ntfy') {
        $re = uc_allow_private() ? '#^https?://[^\s/]+/[^\s/]+#i' : '#^https://[^\s/]+/[^\s/]+#i';
        if (strlen($url) > 300 || !preg_match($re, $url)) return 'The ntfy address must look like https://ntfy.sh/your-topic-name.';
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));
        $ips = uc_resolve($host);
        return is_string($ips) ? $ips : '';
    }
    if ($kind === 'discord') return preg_match('#^https://(discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]+$#', $url) && strlen($url) <= 300 ? '' : 'That does not look like a Discord webhook address. It starts with https://discord.com/api/webhooks/.';
    if ($kind === 'telegram') {
        if (!preg_match('/^\d{5,}:[A-Za-z0-9_-]{30,}$/', $token)) return 'That does not look like a Telegram bot token. @BotFather gives you one that looks like 123456789:AAH….';
        return preg_match('/^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$/', $chat) ? '' : 'The Telegram chat must be a number (like 123456789) or a channel name starting with @.';
    }
    return 'Choose where push alerts should go.';
}

function uc_push_name(string $kind): string { return ['ntfy' => 'ntfy', 'telegram' => 'Telegram', 'discord' => 'Discord'][$kind] ?? $kind; }

/** POST to one address. Returns '' on success or a short reason. The address is looked up once and pinned, and redirects are never followed. */
function uc_post(string $url, string $payload, array $headers, bool $pin): string {
    if (isset($GLOBALS['uc_poster'])) return (string) ($GLOBALS['uc_poster'])($url, $payload, $headers);
    $p = parse_url($url);
    $host = strtolower($p['host'] ?? '');
    $c = curl_init($url);
    $opt = [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $payload, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 10, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_USERAGENT => 'Upcheck/1.0 (alerts)', CURLOPT_PROTOCOLS => uc_allow_private() ? CURLPROTO_HTTP | CURLPROTO_HTTPS : CURLPROTO_HTTPS];
    if ($pin) {
        $ips = uc_resolve($host);
        if (is_string($ips)) { curl_close($c); return $ips; }
        $port = $p['port'] ?? (($p['scheme'] ?? 'https') === 'https' ? 443 : 80);
        $opt[CURLOPT_RESOLVE] = ["$host:$port:" . (str_contains($ips[0], ':') ? "[$ips[0]]" : $ips[0])];
    }
    curl_setopt_array($c, $opt);
    curl_exec($c);
    $err = curl_errno($c) ? 'could not connect' : '';
    $status = (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE);
    curl_close($c);
    if ($err !== '') return $err;
    return $status >= 200 && $status < 300 ? '' : "it answered with status $status";
}

/** Sends one push alert. Returns null when no push channel is set up, otherwise ['ok' => bool, 'err' => string, 'name' => string]. */
function uc_push_send(string $title, string $body, ?array $cfg = null): ?array {
    $cfg ??= uc_push_settings();
    $kind = $cfg['kind'];
    if ($kind === 'none' || uc_push_problem($kind, $cfg['url'], $cfg['token'], $cfg['chat']) !== '') return $kind === 'none' ? null : ['ok' => false, 'err' => 'the settings are not valid', 'name' => uc_push_name($kind)];
    $title = mb_substr(preg_replace('/[\r\n]+/', ' ', $title), 0, 100);
    $body = mb_substr($body, 0, 1500);
    if (isset($GLOBALS['uc_pusher'])) $err = (string) ($GLOBALS['uc_pusher'])($kind, $title, $body);
    elseif ($kind === 'ntfy') $err = uc_post($cfg['url'], $body, ['Title: ' . $title, 'Content-Type: text/plain; charset=utf-8'], true);
    elseif ($kind === 'discord') $err = uc_post($cfg['url'], json_encode(['content' => "**$title**\n$body"], JSON_UNESCAPED_UNICODE), ['Content-Type: application/json'], false);
    else $err = uc_post('https://api.telegram.org/bot' . $cfg['token'] . '/sendMessage', http_build_query(['chat_id' => $cfg['chat'], 'text' => "$title\n\n$body"]), ['Content-Type: application/x-www-form-urlencoded'], false);
    return ['ok' => $err === '', 'err' => $err, 'name' => uc_push_name($kind)];
}

/** Tells everyone by every channel that is set up, and remembers whether it worked, so a broken mail setup does not go unnoticed. */
function uc_alert(string $subject, string $body): void {
    $problems = [];
    $channels = 0;
    foreach (uc_emails(uc_setting('alert_emails')) as $to) {
        $channels++;
        if (!uc_mail($to, $subject, $body)) $problems[] = "email to $to";
    }
    if (($p = uc_push_send($subject, $body)) !== null) {
        $channels++;
        if (!$p['ok']) $problems[] = $p['name'] . ($p['err'] !== '' ? ' (' . $p['err'] . ')' : '');
    }
    if (!$channels) $problems[] = 'nobody is set up to receive alerts';
    uc_set('last_alert_at', (string) time());
    uc_set('last_alert_error', implode('; ', $problems));
}

function uc_duration(int $s): string {
    if ($s < 90) return $s . ' seconds';
    if ($s < 5400) return round($s / 60) . ' minutes';
    if ($s < 172800) return round($s / 3600, 1) . ' hours';
    return round($s / 86400, 1) . ' days';
}

function uc_run_all(?int $now = null): int {
    $now ??= time();
    $db = uc_db();
    $need = max(1, (int) uc_env('UPCHECK_FAILS_BEFORE_DOWN', '2'));
    $n = 0;
    $all = $db->query('SELECT * FROM monitors ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
    $results = uc_check_many($all);
    foreach ($all as $k => $m) {
        $r = $results[$k];
        $db->prepare('INSERT INTO checks (monitor, at, ok, ms, status, err) VALUES (?, ?, ?, ?, ?, ?)')->execute([$m['id'], $now, (int) $r['ok'], $r['ms'], $r['status'], $r['err']]);
        $n++;
        if ($r['ok']) {
            if ($m['state'] === 'down') {
                $inc = $db->prepare('SELECT id, started FROM incidents WHERE monitor = ? AND ended IS NULL ORDER BY id DESC LIMIT 1');
                $inc->execute([$m['id']]);
                $i = $inc->fetch(PDO::FETCH_ASSOC);
                if ($i) $db->prepare('UPDATE incidents SET ended = ? WHERE id = ?')->execute([$now, $i['id']]);
                uc_alert("[Back up] {$m['name']}", "{$m['name']} is working again.\nIt was down for " . uc_duration($now - (int) ($i['started'] ?? $now)) . '.');
            }
            $db->prepare('UPDATE monitors SET state = "up", fails = 0, since = CASE WHEN state = "up" THEN since ELSE ? END, last_ms = ?, last_at = ? WHERE id = ?')->execute([$now, $r['ms'], $now, $m['id']]);
        } else {
            $fails = (int) $m['fails'] + 1;
            if ($fails >= $need && $m['state'] !== 'down') {
                $db->prepare('INSERT INTO incidents (monitor, started, reason) VALUES (?, ?, ?)')->execute([$m['id'], $now, $r['err']]);
                $db->prepare('UPDATE monitors SET state = "down", since = ?, fails = ?, last_ms = ?, last_at = ? WHERE id = ?')->execute([$now, $fails, $r['ms'], $now, $m['id']]);
                uc_alert("[Down] {$m['name']}", "{$m['name']} is not working.\nReason: {$r['err']}\nWe checked $fails times in a row.");
            } else {
                $db->prepare('UPDATE monitors SET fails = ?, last_ms = ?, last_at = ? WHERE id = ?')->execute([$fails, $r['ms'], $now, $m['id']]);
            }
        }
    }
    $db->prepare('DELETE FROM checks WHERE at < ?')->execute([$now - UC_KEEP_DAYS * 86400]);
    $db->prepare('DELETE FROM incidents WHERE ended IS NOT NULL AND ended < ?')->execute([$now - UC_KEEP_DAYS * 86400]);
    uc_set('last_run', (string) $now);
    return $n;
}

function uc_daily(int $monitor, int $days = 30, ?int $now = null): array {
    $now ??= time();
    $from = strtotime(gmdate('Y-m-d', $now - ($days - 1) * 86400) . ' UTC');
    $q = uc_db()->prepare('SELECT strftime("%Y-%m-%d", at, "unixepoch") d, COUNT(*) n, SUM(ok) good FROM checks WHERE monitor = ? AND at >= ? GROUP BY d');
    $q->execute([$monitor, $from]);
    $by = [];
    foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) $by[$r['d']] = round(100 * (int) $r['good'] / (int) $r['n'], 2);
    $out = [];
    for ($i = $days - 1; $i >= 0; $i--) { $d = gmdate('Y-m-d', $now - $i * 86400); $out[$d] = $by[$d] ?? null; }
    return $out;
}

function uc_uptime(int $monitor, int $days, ?int $now = null): ?float {
    $q = uc_db()->prepare('SELECT COUNT(*), SUM(ok) FROM checks WHERE monitor = ? AND at >= ?');
    $q->execute([$monitor, ($now ?? time()) - $days * 86400]);
    [$n, $good] = $q->fetch(PDO::FETCH_NUM);
    return (int) $n ? round(100 * (int) $good / (int) $n, 2) : null;
}
