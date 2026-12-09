<?php
// phpkit: small shared helpers for the Formbox / Upcheck / Clientbox / Sitecheck family.
// Copy this one file next to core.php in each app (see sync.sh). It only defines functions.
//
// Settings (environment variables):
//   KIT_TRUSTED_PROXY    Comma-separated addresses or CIDR ranges of reverse proxies you run or use
//                        (for example "127.0.0.1, 10.0.0.0/8" or Cloudflare's published ranges).
//                        Empty (the default) means: trust no proxy, use the connecting address only.
//   KIT_FORWARDED_HEADER Header that carries the visitor's address. Default: X-Forwarded-For.
declare(strict_types=1);

if (!function_exists('kit_env')) {
    function kit_env(string $k, string $d = ''): string { $v = getenv($k); return $v === false || $v === '' ? $d : (string) $v; }
}

/** True if $ip (v4 or v6) is inside $cidr ("1.2.3.0/24", "2001:db8::/32" or a single address). */
function kit_in_cidr(string $ip, string $cidr): bool {
    $a = @inet_pton($ip);
    if ($a === false) return false;
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
    $b = @inet_pton(trim((string) $net));
    if ($b === false || strlen($a) !== strlen($b)) return false;
    $max = strlen($a) * 8;
    $bits = $bits === null || $bits === '' ? $max : (int) $bits;
    if ($bits < 0 || $bits > $max) return false;
    $full = intdiv($bits, 8);
    if ($full && substr($a, 0, $full) !== substr($b, 0, $full)) return false;
    $rest = $bits % 8;
    if (!$rest) return true;
    $mask = (0xFF << (8 - $rest)) & 0xFF;
    return (ord($a[$full]) & $mask) === (ord($b[$full]) & $mask);
}

function kit_trusted_proxies(): array {
    return array_values(array_filter(array_map('trim', preg_split('/[,\s;]+/', kit_env('KIT_TRUSTED_PROXY')) ?: [])));
}

function kit_is_trusted_proxy(string $ip): bool {
    foreach (kit_trusted_proxies() as $c) if (kit_in_cidr($ip, $c)) return true;
    return false;
}

/** The visitor's address. Forwarding headers are only believed when the connection comes from a trusted proxy. */
function kit_client_ip(): string {
    $peer = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if (@inet_pton($peer) === false) return '0.0.0.0';
    if (!kit_is_trusted_proxy($peer)) return $peer;
    $hdr = 'HTTP_' . strtoupper(str_replace('-', '_', kit_env('KIT_FORWARDED_HEADER', 'X-Forwarded-For')));
    $chain = array_map('trim', explode(',', (string) ($_SERVER[$hdr] ?? '')));
    // Walk from the nearest hop outwards; the first address that is not one of our proxies is the visitor.
    for ($i = count($chain) - 1; $i >= 0; $i--) {
        $ip = $chain[$i];
        if (@inet_pton($ip) === false) return $peer; // a malformed header is not believed
        if (!kit_is_trusted_proxy($ip)) return $ip;
    }
    return $peer;
}

/** HTTPS, including when a trusted proxy terminated it. */
function kit_is_https(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') return true;
    return kit_is_trusted_proxy((string) ($_SERVER['REMOTE_ADDR'] ?? '')) && strtolower(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0])) === 'https';
}

/** The part of an address that identifies one network: the address itself for IPv4, the /64 for IPv6. */
function kit_net(string $ip): string {
    $b = @inet_pton($ip);
    if ($b === false) return '0';
    if (strlen($b) === 4) return $ip;
    return bin2hex(substr($b, 0, 8)) . '::/64';
}

const KIT_NON_PUBLIC = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    '::/128', '::1/128', '64:ff9b::/96', '100::/64', '2001::/32', '2001:db8::/32', '2002::/16', 'fc00::/7', 'fe80::/10', 'ff00::/8',
];

/** True only for addresses on the public internet. An IPv4 address hidden inside an IPv6 one is judged as IPv4. */
function kit_public_ip(string $ip): bool {
    $b = @inet_pton($ip);
    if ($b === false) return false;
    if (strlen($b) === 16 && substr($b, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xFF\xFF") return kit_public_ip(inet_ntop(substr($b, 12)));
    foreach (KIT_NON_PUBLIC as $c) if (kit_in_cidr($ip, $c)) return false;
    return true;
}
