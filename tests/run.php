<?php
// Run with: php tests/run.php   (needs curl and pdo_sqlite)
declare(strict_types=1);
$root = dirname(__DIR__);
$work = sys_get_temp_dir() . '/upcheck-test-' . bin2hex(random_bytes(4));
mkdir($work, 0700, true);
putenv('UPCHECK_ALLOW_PRIVATE=1');
putenv("UPCHECK_DATA_DIR=$work/data");
$passed = $failed = 0;
function check(string $name, bool $ok, string $info = ''): void {
    global $passed, $failed;
    $ok ? $passed++ : $failed++;
    echo ($ok ? 'PASS ' : 'FAIL ') . $name . ($ok || $info === '' ? '' : "  ($info)") . "\n";
}
@unlink(sys_get_temp_dir() . '/upcheck-test-down');
require "$root/lib.php";

$port = 19200 + random_int(0, 300);
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$root/tests/target.php"], [0 => ['pipe', 'r'], 1 => ['file', "$work/t.log", 'a'], 2 => ['file', "$work/t.log", 'a']], $pipes, null, getenv() + ['PHP_CLI_SERVER_WORKERS' => '4']);
$wport = $port + 400;
$web = proc_open([PHP_BINARY, '-S', "127.0.0.1:$wport", '-t', $root], [0 => ['pipe', 'r'], 1 => ['file', "$work/w.log", 'a'], 2 => ['file', "$work/w.log", 'a']], $pipes2, $root, ['UPCHECK_ALLOW_PRIVATE' => '1', "UPCHECK_DATA_DIR" => "$work/data", 'PHP_CLI_SERVER_WORKERS' => '4'] + getenv());
foreach ([$port, $wport] as $p) for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $p); $i++) usleep(100000);

try {
    $base = "http://127.0.0.1:$port";
    $m = fn(string $path, array $o = []) => $o + ['id' => 1, 'url' => $base . $path, 'expect' => 0, 'keyword' => '', 'timeout' => 10, 'name' => 'T'];

    check('engine: a working page is up', uc_check($m('/ok'))['ok'] === true);
    $r = uc_check($m('/err'));
    check('engine: a 500 is down with a reason', !$r['ok'] && $r['status'] === 500 && str_contains($r['err'], '500'));
    check('engine: a wrong expected status is down', !uc_check($m('/ok', ['expect' => 201]))['ok'] && uc_check($m('/ok', ['expect' => 200]))['ok']);
    check('engine: redirects are followed', uc_check($m('/redir'))['ok'] === true);
    check('engine: the keyword must be on the page', uc_check($m('/ok', ['keyword' => 'hello']))['ok'] && !uc_check($m('/ok', ['keyword' => 'goodbye']))['ok']);
    $r = uc_check($m('/slow', ['timeout' => 2]));
    check('engine: a slow page times out', !$r['ok'] && str_contains($r['err'], 'Timed out'), $r['err']);
    check('engine: a closed port is down', !uc_check($m('/', ['url' => 'http://127.0.0.1:1/']))['ok']);
    putenv('UPCHECK_ALLOW_PRIVATE=0');
    check('ssrf: private addresses are refused by default', !uc_check($m('/ok'))['ok'] && str_contains(uc_check($m('/ok'))['err'], 'private') && str_contains(uc_clean_url('http://169.254.169.254/'), 'private') && str_contains(uc_clean_url('http://[::1]/'), 'private'));
    check('ssrf: other schemes are refused', !preg_match('#^https?://#', uc_clean_url('ftp://example.com')) && !preg_match('#^https?://#', uc_clean_url('http://user:pw@example.com')));
    putenv('UPCHECK_ALLOW_PRIVATE=1');
    check('clean: a bare name gets https', uc_clean_url('127.0.0.1:' . $port) === 'https://127.0.0.1:' . $port);

    $mails = [];
    $GLOBALS['uc_mailer'] = function ($to, $subject, $body) use (&$mails) { $mails[] = compact('to', 'subject', 'body'); return true; };
    uc_set('alert_emails', 'boss@example.com, ops@example.com');
    $db = uc_db();
    $ins = $db->prepare('INSERT INTO monitors (name, url, created) VALUES (?, ?, ?)');
    $ins->execute(['Flaky', "$base/flaky", time()]);
    $ins->execute(['Steady', "$base/ok", time()]);
    $flaky = (int) $db->query('SELECT id FROM monitors WHERE name = "Flaky"')->fetchColumn();
    $t = time() - 3000;
    uc_run_all($t);
    $st = fn(string $n) => $db->query("SELECT state FROM monitors WHERE name = '$n'")->fetchColumn();
    check('run: both are up after the first check', $st('Flaky') === 'up' && $st('Steady') === 'up' && !$mails);
    touch(sys_get_temp_dir() . '/upcheck-test-down');
    uc_run_all($t + 300);
    check('run: one failure does not alert yet', $st('Flaky') === 'up' && !$mails);
    uc_run_all($t + 600);
    check('run: two failures in a row mark it down and alert everyone once', $st('Flaky') === 'down' && count($mails) === 2 && str_contains($mails[0]['subject'], '[Down] Flaky') && str_contains($mails[0]['body'], '503'));
    uc_run_all($t + 900);
    check('run: staying down does not send more alerts', count($mails) === 2 && (int) $db->query('SELECT COUNT(*) FROM incidents')->fetchColumn() === 1);
    unlink(sys_get_temp_dir() . '/upcheck-test-down');
    uc_run_all($t + 1200);
    $inc = $db->query('SELECT * FROM incidents')->fetch(PDO::FETCH_ASSOC);
    check('run: coming back closes the incident and alerts', $st('Flaky') === 'up' && (int) $inc['ended'] === $t + 1200 && count($mails) === 4 && str_contains($mails[2]['subject'], '[Back up]') && str_contains($mails[2]['body'], 'minutes'));
    $db->prepare('UPDATE checks SET at = ? WHERE monitor = ?')->execute([time() - 100 * 86400, $flaky]);
    uc_run_all(time());
    check('run: checks older than 90 days are removed', (int) $db->query('SELECT COUNT(*) FROM checks WHERE at < ' . (time() - 91 * 86400))->fetchColumn() === 0);
    $u = uc_uptime($flaky, 30);
    check('uptime: a percentage is worked out', $u !== null && $u > 0 && $u <= 100, (string) $u);
    $days = uc_daily($flaky);
    check('uptime: 30 days of bars, today has data', count($days) === 30 && end($days) !== null && reset($days) === null);
    check('mail: header injection and bad addresses are refused', !uc_mail("a@b.com\r\nBcc: x@y.com", 's', 'b') && !uc_mail('not-an-address', 's', 'b') && uc_emails("a@b.com, bad, c@d.org\nx@y.com") === ['a@b.com', 'c@d.org', 'x@y.com']);

    // a made-up value in the shape of a Telegram token, built in pieces so secret scanners do not mistake it for a real one
    $fakeTg = '123456789' . ':' . 'AAH' . str_repeat('x', 35);
    // ---- push alerts, alert bookkeeping, parallel checks, the run lock ----
    check('push: ntfy needs an https topic address', uc_push_problem('ntfy', 'nope', '', '') !== '' && uc_push_problem('ntfy', 'https://ntfy.sh/', '', '') !== '');
    check('push: discord must be a discord webhook', uc_push_problem('discord', 'https://evil.example/api/webhooks/1/x', '', '') !== '' && uc_push_problem('discord', 'https://discord.com/api/webhooks/123456/AbC_dEf-1', '', '') === '');
    check('push: telegram token and chat are checked', uc_push_problem('telegram', '', 'abc', '1') !== '' && uc_push_problem('telegram', '', $fakeTg, 'not a chat') !== '' && uc_push_problem('telegram', '', $fakeTg, '-100123456') === '' && uc_push_problem('telegram', '', $fakeTg, '@mychannel') === '');
    putenv('UPCHECK_ALLOW_PRIVATE=0');
    check('push: an ntfy address on a private network is refused', str_contains(uc_push_problem('ntfy', 'https://127.0.0.1/topic', '', ''), 'private') && str_contains(uc_push_problem('ntfy', 'https://100.64.0.5/topic', '', ''), 'private'));
    putenv('UPCHECK_ALLOW_PRIVATE=1');
    check('push: nothing is sent when no channel is chosen', uc_push_send('t', 'b', ['kind' => 'none', 'url' => '', 'token' => '', 'chat' => '']) === null);
    $pushed = [];
    $GLOBALS['uc_pusher'] = function ($kind, $title, $body) use (&$pushed) { $pushed[] = compact('kind', 'title', 'body'); return ''; };
    $r = uc_push_send("Down\r\nX-Evil: 1", str_repeat('x', 3000), ['kind' => 'ntfy', 'url' => "$base/topic", 'token' => '', 'chat' => '']);
    check('push: titles lose line breaks and long bodies are cut', $r['ok'] && !str_contains($pushed[0]['title'], "\n") && mb_strlen($pushed[0]['body']) === 1500);
    uc_set('push_kind', 'ntfy'); uc_set('push_url', "$base/topic"); uc_set('alert_emails', 'boss@example.com');
    $mails = []; $pushed = [];
    uc_alert('[Down] X', 'it broke');
    check('alert: email and push both go out, and success is remembered', count($mails) === 1 && count($pushed) === 1 && uc_setting('last_alert_error') === '' && (int) uc_setting('last_alert_at') > 0);
    $GLOBALS['uc_mailer'] = fn() => false;
    uc_alert('[Down] X', 'it broke');
    check('alert: a failed email is recorded instead of vanishing', str_contains(uc_setting('last_alert_error'), 'email to boss@example.com'));
    $GLOBALS['uc_pusher'] = fn() => 'it answered with status 500';
    uc_alert('[Down] X', 'it broke');
    check('alert: a failed push is recorded with its reason', str_contains(uc_setting('last_alert_error'), 'ntfy (it answered with status 500)'));
    uc_set('alert_emails', ''); uc_set('push_kind', 'none');
    uc_alert('[Down] X', 'it broke');
    check('alert: having nobody to tell is recorded too', str_contains(uc_setting('last_alert_error'), 'nobody is set up'));
    unset($GLOBALS['uc_pusher']);
    $GLOBALS['uc_mailer'] = function ($to, $subject, $body) use (&$mails) { $mails[] = compact('to', 'subject', 'body'); return true; };
    uc_set('alert_emails', 'boss@example.com, ops@example.com');

    // a fresh little server with plenty of workers, so earlier slow requests cannot be holding the pool
    $pport = $port + 800;
    $psrv = proc_open([PHP_BINARY, '-S', "127.0.0.1:$pport", "$root/tests/target.php"], [0 => ['pipe', 'r'], 1 => ['file', "$work/p.log", 'a'], 2 => ['file', "$work/p.log", 'a']], $ppipes, null, getenv() + ['PHP_CLI_SERVER_WORKERS' => '8']);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $pport); $i++) usleep(100000);
    $pm = fn(string $path, array $o = []) => $o + ['id' => 1, 'url' => "http://127.0.0.1:$pport" . $path, 'expect' => 0, 'keyword' => '', 'timeout' => 10, 'name' => 'T'];
    $t0 = microtime(true);
    $many = uc_check_many([$pm('/slow'), $pm('/slow'), $pm('/slow')]);
    $took = microtime(true) - $t0;
    $mixed = uc_check_many([$pm('/ok'), $pm('/err'), $pm('/ok')]);
    proc_terminate($psrv); proc_close($psrv);
    check('parallel: three 4-second sites take about 4 seconds, not 12', $took < 8.5 && $many[0]['ok'] && $many[1]['ok'] && $many[2]['ok'], round($took, 1) . 's');
    check('parallel: results stay in the order given, each with its own answer and time', $mixed[0]['ok'] && !$mixed[1]['ok'] && $mixed[1]['status'] === 500 && $mixed[2]['ok'] && $mixed[0]['ms'] < 3000 && $many[0]['ms'] >= 3500, json_encode(array_column($many, 'ms')) . json_encode(array_column($mixed, 'ms')));
    $redir = uc_check_many([$m('/redir'), $m('/', ['url' => 'http://127.0.0.1:1/'])]);
    check('parallel: redirects are followed and a dead port fails alone', $redir[0]['ok'] && !$redir[1]['ok'] && $redir[1]['err'] !== '');
    check('parallel: an empty list is fine', uc_check_many([]) === []);
    $lock = uc_try_lock();
    check('lock: a second run cannot start while one holds the lock', $lock !== null && uc_try_lock() === null);

    $db->prepare('UPDATE monitors SET name = ? WHERE name = "Steady"')->execute(['<b>Shop</b> & co']);
    $get = function (string $path, ?array $post = null, string $jar = 'a') use ($wport, $work) {
        $c = curl_init("http://127.0.0.1:$wport/$path");
        curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => "$work/$jar", CURLOPT_COOKIEJAR => "$work/$jar", CURLOPT_PROXY => '']);
        if ($post !== null) curl_setopt($c, CURLOPT_POSTFIELDS, http_build_query($post));
        $raw = curl_exec($c); $n = curl_getinfo($c, CURLINFO_HEADER_SIZE);
        $o = ['status' => curl_getinfo($c, CURLINFO_RESPONSE_CODE), 'headers' => substr((string) $raw, 0, $n), 'body' => substr((string) $raw, $n)];
        curl_close($c);
        return $o;
    };
    $page = $get('');
    check('page: the status page shows names, a banner and the strip', $page['status'] === 200 && str_contains($page['body'], 'class="strip"') && str_contains($page['body'], 'All services are working') && str_contains($page['body'], 'Flaky'));
    check('page: names are escaped and addresses stay private', str_contains($page['body'], '&lt;b&gt;Shop&lt;/b&gt;') && !str_contains($page['body'], '127.0.0.1') && !str_contains($page['body'], '<b>Shop'));
    check('page: it refreshes itself and has strict headers', str_contains($page['body'], 'http-equiv="refresh"') && preg_match("/content-security-policy:[^\n]*default-src 'none'/i", $page['headers']) && !str_contains($page['body'], '<script'));
    check('page: past problems are listed', str_contains($page['body'], 'Recent problems') && str_contains($page['body'], 'had a problem'));
    check('page: the command line files are not served', $get('cron.php')['status'] === 404 && $get('admin-password.php')['status'] === 404);
    check('page: private files cannot be fetched', $get('core.php')['status'] === 200 && $get('core.php')['body'] === '');

    $login = $get('admin.php');
    check('admin: it asks for a login', str_contains($login['body'], 'Admin password'));
    $csrf = fn(string $html) => preg_match('/name="csrf" value="([0-9a-f]+)"/', $html, $mm) ? $mm[1] : '';
    $tok = $csrf($login['body']);
    $noPw = $get('admin.php', ['csrf' => $tok, 'do' => 'login', 'password' => 'x']);
    check('admin: login is refused until a password is set', str_contains($noPw['body'], 'php admin-password.php'));
    file_put_contents("$work/data/admin.hash", password_hash('correct horse battery', PASSWORD_DEFAULT));
    $bad = $get('admin.php', ['csrf' => $tok, 'do' => 'login', 'password' => 'wrong']);
    check('admin: a wrong password is refused', $bad['status'] === 401 && str_contains($bad['body'], 'not right'));
    check('admin: a forged form is refused', $get('admin.php', ['csrf' => 'nope', 'do' => 'login', 'password' => 'correct horse battery'])['status'] === 403);
    check('admin: actions need a login', $get('admin.php', ['csrf' => $tok, 'do' => 'delete', 'id' => '1'], 'fresh')['status'] === 403 && (int) $db->query('SELECT COUNT(*) FROM monitors')->fetchColumn() === 2);
    $ok = $get('admin.php', ['csrf' => $tok, 'do' => 'login', 'password' => 'correct horse battery']);
    check('admin: the right password logs in', $ok['status'] === 302);
    $dash = $get('admin.php'); $tok = $csrf($dash['body']);
    check('admin: the dashboard lists services', str_contains($dash['body'], 'Watched services') && str_contains($dash['body'], 'Flaky'));
    $add = fn(array $x) => $get('admin.php', array_replace(['csrf' => $tok, 'do' => 'add', 'name' => 'Blog', 'url' => $base . '/ok', 'expect' => '', 'timeout' => '10'], $x));
    check('admin: a service can be added', str_contains($add([])['body'], 'Added.') && (int) $db->query('SELECT COUNT(*) FROM monitors WHERE name = "Blog"')->fetchColumn() === 1);
    putenv('UPCHECK_ALLOW_PRIVATE=0');
    $web2 = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . ($wport + 1), '-t', $root], [0 => ['pipe', 'r'], 1 => ['file', "$work/w2.log", 'a'], 2 => ['file', "$work/w2.log", 'a']], $p2, $root, ['UPCHECK_ALLOW_PRIVATE' => '0', 'UPCHECK_DATA_DIR' => "$work/data"] + getenv());
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $wport + 1); $i++) usleep(100000);
    putenv('UPCHECK_ALLOW_PRIVATE=1');
    $c = curl_init('http://127.0.0.1:' . ($wport + 1) . '/admin.php');
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEFILE => "$work/a", CURLOPT_COOKIEJAR => "$work/a", CURLOPT_PROXY => '', CURLOPT_POSTFIELDS => http_build_query(['csrf' => $tok, 'do' => 'add', 'name' => 'Inside', 'url' => 'http://127.0.0.1/', 'timeout' => '10'])]);
    $res = (string) curl_exec($c); curl_close($c);
    check('admin: private addresses cannot be added by default', str_contains($res, 'private network') && (int) $db->query('SELECT COUNT(*) FROM monitors WHERE name = "Inside"')->fetchColumn() === 0);
    proc_terminate($web2); proc_close($web2);
    check('admin: a bad status number is refused', str_contains($add(['name' => 'X', 'expect' => '999'])['body'], 'between 100 and 599'));
    check('admin: an empty name is refused', str_contains($add(['name' => '  '])['body'], 'Give it a name'));
    $set = $get('admin.php', ['csrf' => $tok, 'do' => 'settings', 'emails' => 'a@b.com, junk, c@d.com', 'title' => 'ACME status']);
    check('admin: alert emails are cleaned and saved', uc_setting('alert_emails') === 'a@b.com, c@d.com' && uc_setting('page_title') === 'ACME status');
    check('admin: the public page uses the new title', str_contains($get('')['body'], 'ACME status'));
    $r = $get('admin.php', ['csrf' => $tok, 'do' => 'run']);
    check('admin: "Check now" refuses to run on top of a run in progress', str_contains($r['body'], 'already running'));
    flock($lock, LOCK_UN); fclose($lock);
    check('admin: "Check now" works once the lock is free', str_contains($get('admin.php', ['csrf' => $tok, 'do' => 'run'])['body'], 'Checked '));
    $bad = $get('admin.php', ['csrf' => $tok, 'do' => 'settings', 'emails' => 'z@z.com', 'title' => 'Should not save', 'push_kind' => 'ntfy', 'ntfy_url' => 'nope']);
    check('admin: a bad push address saves nothing, not even the other fields', str_contains($bad['body'], 'Nothing was saved') && uc_setting('page_title') === 'ACME status' && uc_setting('alert_emails') === 'a@b.com, c@d.com');
    $good = $get('admin.php', ['csrf' => $tok, 'do' => 'settings', 'emails' => 'a@b.com', 'title' => 'ACME status', 'push_kind' => 'ntfy', 'ntfy_url' => "$base/mytopic"]);
    check('admin: a good ntfy address is saved', str_contains($good['body'], 'Saved.') && uc_setting('push_kind') === 'ntfy' && uc_setting('push_url') === "$base/mytopic");
    $tg = $get('admin.php', ['csrf' => $tok, 'do' => 'settings', 'emails' => 'a@b.com', 'title' => 'ACME status', 'push_kind' => 'telegram', 'tg_token' => $fakeTg, 'tg_chat' => '12345']);
    $keep = $get('admin.php', ['csrf' => $tok, 'do' => 'settings', 'emails' => 'a@b.com', 'title' => 'ACME status', 'push_kind' => 'telegram', 'tg_token' => '', 'tg_chat' => '12345']);
    check('admin: a saved Telegram token is kept when the box is left blank, and never shown', str_contains($keep['body'], 'Saved.') && uc_setting('tg_token') === $fakeTg && !str_contains($keep['body'], $fakeTg));
    $get('admin.php', ['csrf' => $tok, 'do' => 'settings', 'emails' => 'a@b.com', 'title' => 'ACME status', 'push_kind' => 'ntfy', 'ntfy_url' => "$base/mytopic"]);
    $tp = $get('admin.php', ['csrf' => $tok, 'do' => 'testpush']);
    check('admin: a test push that the server refuses is reported, with the reason', str_contains($tp['body'], 'failed') && str_contains($tp['body'], 'status 404'));
    uc_set('last_alert_at', (string) time()); uc_set('last_alert_error', 'email to a@b.com');
    check('admin: a failed alert shows a warning on the dashboard', str_contains($get('admin.php')['body'], 'was not delivered everywhere'));
    $mails = [];
    $get('admin.php', ['csrf' => $tok, 'do' => 'testmail']);
    $get('admin.php', ['csrf' => $tok, 'do' => 'delete', 'id' => (string) $flaky]);
    check('admin: delete removes the service and its history', (int) $db->query("SELECT COUNT(*) FROM checks WHERE monitor = $flaky")->fetchColumn() === 0 && (int) $db->query("SELECT COUNT(*) FROM monitors WHERE id = $flaky")->fetchColumn() === 0);
    $get('admin.php', ['csrf' => $tok, 'do' => 'logout']);
    check('admin: logging out locks it again', str_contains($get('admin.php')['body'], 'Admin password'));
    for ($i = 0; $i < 6; $i++) $get('admin.php', ['csrf' => $csrf($get('admin.php', null, 'brute')['body']), 'do' => 'login', 'password' => 'guess' . $i], 'brute');
    check('admin: guessing is slowed down', str_contains($get('admin.php', ['csrf' => $csrf($get('admin.php', null, 'brute')['body']), 'do' => 'login', 'password' => 'correct horse battery'], 'brute')['body'], 'Too many tries'));
    $cron = shell_exec('UPCHECK_ALLOW_PRIVATE=1 UPCHECK_DATA_DIR=' . escapeshellarg("$work/data") . ' ' . PHP_BINARY . ' ' . escapeshellarg("$root/cron.php") . ' 2>&1');
    check('cron: it runs from the command line', str_contains((string) $cron, 'monitors checked'), (string) $cron);
} finally {
    foreach ([$srv, $web] as $p) { proc_terminate($p); proc_close($p); }
    @unlink(sys_get_temp_dir() . '/upcheck-test-down');
    exec('rm -rf ' . escapeshellarg($work));
}
echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
