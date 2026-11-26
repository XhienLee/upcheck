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

function uc_allow_private(): bool { return uc_env('UPCHECK_ALLOW_PRIVATE') === '1'; }

function uc_public_ip(string $ip): bool {
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false
        && !preg_match('/^(::ffff:|64:ff9b:|2002:|fe80:|fc|fd)/i', $ip);
}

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

function uc_check(array $m): array {
    $url = $m['url'];
    $start = microtime(true);
    $res = ['ok' => false, 'ms' => 0, 'status' => 0, 'err' => ''];
    $timeout = max(2, min(30, (int) $m['timeout']));
    for ($hop = 0; $hop <= 3; $hop++) {
        $p = parse_url($url);
        $host = strtolower($p['host'] ?? '');
        $ips = uc_resolve($host);
        if (is_string($ips)) { $res['err'] = $ips; break; }
        $scheme = strtolower($p['scheme'] ?? 'http');
        $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
        $ip = $ips[0];
        $headers = []; $body = '';
        $c = curl_init($url);
        curl_setopt_array($c, [
            CURLOPT_RESOLVE => ["$host:$port:" . (str_contains($ip, ':') ? "[$ip]" : $ip)],
            CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_USERAGENT => 'Upcheck/1.0 (uptime monitor)', CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER => ['Accept-Encoding: identity'],
            CURLOPT_HEADERFUNCTION => function ($c, $l) use (&$headers) { if (($i = strpos($l, ':')) > 0) $headers[strtolower(substr($l, 0, $i))] = trim(substr($l, $i + 1)); return strlen($l); },
            CURLOPT_WRITEFUNCTION => function ($c, $d) use (&$body) { $body .= $d; return strlen($body) > 262144 ? -1 : strlen($d); },
        ]);
        curl_exec($c);
        $errno = curl_errno($c);
        $status = (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE);
        $error = curl_error($c);
        curl_close($c);
        if ($errno && $errno !== 23) { $res['err'] = $errno === 28 ? 'Timed out after ' . $timeout . ' seconds' : ($errno === 60 ? 'The security certificate is not valid' : 'Could not connect (' . $error . ')'); break; }
        if ($status >= 300 && $status < 400 && isset($headers['location']) && $hop < 3) {
            $url = uc_absolute($url, $headers['location']);
            continue;
        }
        $res['status'] = $status;
        $want = (int) $m['expect'];
        $statusOk = $want > 0 ? $status === $want : ($status >= 200 && $status < 400);
        if (!$statusOk) $res['err'] = "Answered with status $status";
        elseif ($m['keyword'] !== '' && stripos($body, $m['keyword']) === false) $res['err'] = 'The page does not contain "' . $m['keyword'] . '"';
        else $res['ok'] = true;
        break;
    }
    $res['ms'] = (int) round((microtime(true) - $start) * 1000);
    return $res;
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

function uc_alert(string $subject, string $body): void {
    foreach (uc_emails(uc_setting('alert_emails')) as $to) uc_mail($to, $subject, $body);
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
    foreach ($db->query('SELECT * FROM monitors ORDER BY id')->fetchAll(PDO::FETCH_ASSOC) as $m) {
        $r = uc_check($m);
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
