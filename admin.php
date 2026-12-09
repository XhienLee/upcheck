<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';
uc_session();

$msg = '';
$err = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!uc_csrf_ok()) { http_response_code(403); exit('The form expired. Go back and try again.'); }
    $do = (string) ($_POST['do'] ?? '');
    if ($do === 'login') {
        $err = uc_admin_login((string) ($_POST['password'] ?? ''));
        if ($err === '') { header('Location: admin.php'); exit; }
        http_response_code(401);
        uc_login_form($err); exit;
    }
    if (!uc_is_admin()) { http_response_code(401); uc_login_form('Please log in.'); exit; }
    $db = uc_db();
    if ($do === 'logout') { uc_admin_logout(); header('Location: admin.php'); exit; }
    if ($do === 'add') {
        $name = trim((string) ($_POST['name'] ?? ''));
        $url = uc_clean_url((string) ($_POST['url'] ?? ''));
        $expect = (int) ($_POST['expect'] ?? 0);
        $timeout = max(2, min(30, (int) ($_POST['timeout'] ?? 10)));
        $keyword = substr(trim((string) ($_POST['keyword'] ?? '')), 0, 100);
        if ($name === '' || mb_strlen($name) > 80) $err = 'Give it a name (up to 80 characters).';
        elseif (!preg_match('#^https?://#', $url)) $err = $url;
        elseif ($expect !== 0 && ($expect < 100 || $expect > 599)) $err = 'The expected status must be between 100 and 599, or empty.';
        elseif ((int) $db->query('SELECT COUNT(*) FROM monitors')->fetchColumn() >= 50) $err = 'You can watch up to 50 services.';
        else {
            $db->prepare('INSERT INTO monitors (name, url, expect, keyword, timeout, created) VALUES (?, ?, ?, ?, ?, ?)')->execute([$name, $url, $expect, $keyword, $timeout, time()]);
            $msg = 'Added. The first check runs at the next cron run, or press Check now.';
        }
    } elseif ($do === 'delete') {
        $id = (int) ($_POST['id'] ?? 0);
        foreach (['monitors' => 'id', 'checks' => 'monitor', 'incidents' => 'monitor'] as $t => $col) $db->prepare("DELETE FROM $t WHERE $col = ?")->execute([$id]);
        $msg = 'Deleted.';
    } elseif ($do === 'run') {
        if (!($lock = uc_try_lock())) $err = 'A check is already running. Wait a minute and look again.';
        else { set_time_limit(120); $n = uc_run_all(); flock($lock, LOCK_UN); fclose($lock); $msg = "Checked $n service(s)."; }
    } elseif ($do === 'settings') {
        $emails = uc_emails((string) ($_POST['emails'] ?? ''));
        $t = trim((string) ($_POST['title'] ?? ''));
        $kind = (string) ($_POST['push_kind'] ?? 'none');
        $kind = in_array($kind, ['none', 'ntfy', 'telegram', 'discord'], true) ? $kind : 'none';
        $cur = uc_push_settings();
        $url = trim((string) ($kind === 'discord' ? ($_POST['discord_url'] ?? '') : ($_POST['ntfy_url'] ?? '')));
        $token = trim((string) ($_POST['tg_token'] ?? '')) ?: $cur['token']; // blank keeps the saved token
        $chat = trim((string) ($_POST['tg_chat'] ?? ''));
        $prob = uc_push_problem($kind, $url, $token, $chat);
        if ($prob !== '') $err = $prob . ' Nothing was saved.';
        else {
            uc_set('alert_emails', implode(', ', $emails));
            uc_set('page_title', $t === '' ? 'Service status' : mb_substr($t, 0, 80));
            uc_set('push_kind', $kind);
            if ($kind === 'ntfy' || $kind === 'discord') uc_set('push_url', $url);
            if ($kind === 'telegram') { uc_set('tg_token', $token); uc_set('tg_chat', $chat); }
            $msg = 'Saved.';
        }
    } elseif ($do === 'testpush') {
        $r = uc_push_send('Upcheck test', 'This is a test alert from Upcheck.');
        if ($r === null) $err = 'No push channel is set up yet. Choose one, save, then try again.';
        elseif ($r['ok']) $msg = 'Test alert sent to ' . $r['name'] . '.';
        else $err = 'The test alert to ' . $r['name'] . ' failed: ' . $r['err'] . '.';
    } elseif ($do === 'testmail') {
        $sent = 0;
        foreach (uc_emails(uc_setting('alert_emails')) as $to) $sent += uc_mail($to, 'Upcheck test', 'This is a test alert from Upcheck.') ? 1 : 0;
        $msg = $sent ? "Test email sent to $sent address(es)." : '';
        $err = $sent ? '' : 'No email could be sent. Add an address first, and check that the server can send mail.';
    }
}

if (!uc_is_admin()) { uc_login_form(); exit; }
$monitors = uc_db()->query('SELECT * FROM monitors ORDER BY name COLLATE NOCASE')->fetchAll(PDO::FETCH_ASSOC);
$lastRun = (int) uc_setting('last_run', '0');
$push = uc_push_settings();
$lastAlertError = uc_setting('last_alert_error');
$lastAlertAt = (int) uc_setting('last_alert_at', '0');
$nav = '<a href="./">Status page</a><form method="post">' . uc_csrf_field() . '<button name="do" value="logout">Log out</button></form>';
uc_page('Admin', function () use ($monitors, $msg, $err, $lastRun, $push, $lastAlertError, $lastAlertAt) { ?>
    <h1>Admin</h1>
    <?php if ($msg): ?><p class="notice" role="status"><?= h($msg) ?></p><?php endif; ?>
    <?php if ($err): ?><p class="error" role="alert"><?= h($err) ?></p><?php endif; ?>
    <?php if ($lastAlertAt && $lastAlertError !== ''): ?><p class="error" role="alert">The last alert (<?= h(gmdate('j M Y, H:i', $lastAlertAt)) ?> UTC) was not delivered everywhere: <?= h($lastAlertError) ?>. Check the settings below and press a test button.</p><?php endif; ?>
    <?php if (!$lastRun || time() - $lastRun > 1800): ?>
        <p class="notice warnbox">Checks are not running on a schedule. Add this line to the server's cron:<code class="block">*/5 * * * * php <?= h(__DIR__) ?>/cron.php</code></p>
    <?php else: ?><p class="muted">Last check: <?= h(uc_duration(time() - $lastRun)) ?> ago.</p><?php endif; ?>

    <h2>Watched services</h2>
    <?php if ($monitors): ?><div class="scroll"><table>
        <tr><th>Name</th><th>Address</th><th>State</th><th></th></tr>
        <?php foreach ($monitors as $m): ?><tr>
            <td><?= h($m['name']) ?></td><td><?= h($m['url']) ?><?= $m['keyword'] !== '' ? '<br><span class="muted">must contain "' . h($m['keyword']) . '"</span>' : '' ?></td>
            <td><span class="badge <?= h($m['state']) ?>"><?= h($m['state']) ?></span></td>
            <td><details class="del"><summary>Delete</summary><form method="post"><?= uc_csrf_field() ?><input type="hidden" name="id" value="<?= (int) $m['id'] ?>"><button class="btn small danger" name="do" value="delete">Yes, delete <?= h($m['name']) ?></button></form></details></td>
        </tr><?php endforeach; ?>
    </table></div>
    <form method="post" class="mt"><?= uc_csrf_field() ?><button class="btn small ghost" name="do" value="run">Check now</button></form>
    <?php else: ?><p class="muted">Nothing yet. Add your first service below.</p><?php endif; ?>

    <form method="post" class="card mt"><?= uc_csrf_field() ?>
        <h2>Add a service</h2>
        <div class="row">
            <label class="field"><span class="label">Name</span><input class="input" name="name" placeholder="My website" required maxlength="80"></label>
            <label class="field"><span class="label">Address</span><input class="input" name="url" placeholder="example.com" required inputmode="url" autocapitalize="off"></label>
        </div>
        <div class="row mt">
            <label class="field"><span class="label">Must contain (optional)</span><input class="input" name="keyword" placeholder="a word on the page" maxlength="100"></label>
            <label class="field"><span class="label">Expected status (optional)</span><input class="input" name="expect" inputmode="numeric" placeholder="any 2xx or 3xx"></label>
            <label class="field"><span class="label">Give up after (seconds)</span><input class="input" name="timeout" inputmode="numeric" value="10"></label>
        </div>
        <button class="btn small mt" name="do" value="add">Add service</button>
    </form>

    <form method="post" class="card mt"><?= uc_csrf_field() ?>
        <h2>Alerts and page</h2>
        <label class="field"><span class="label">Who gets an email when something goes down or comes back?</span><input class="input" name="emails" value="<?= h(uc_setting('alert_emails')) ?>" placeholder="you@example.com, a colleague@example.com"></label>
        <p class="help">Separate several addresses with commas. An alert is sent after <?= (int) uc_env('UPCHECK_FAILS_BEFORE_DOWN', '2') ?> failed checks in a row, so one slow answer won't wake you up.</p>
        <label class="field mt"><span class="label">Also send a push message to your phone (optional)</span>
            <select class="input" name="push_kind"><?php foreach (['none' => 'No, email only', 'ntfy' => 'ntfy (easiest, no account)', 'telegram' => 'Telegram', 'discord' => 'Discord'] as $k => $n): ?><option value="<?= h($k) ?>"<?= $push['kind'] === $k ? ' selected' : '' ?>><?= h($n) ?></option><?php endforeach; ?></select></label>
        <p class="help">Fill in only the channel you chose. <b>ntfy:</b> install the ntfy app, subscribe to a topic name only you know, then paste https://ntfy.sh/that-topic. <b>Telegram:</b> message @BotFather, send /newbot, copy the token, send your new bot a message, then enter your chat number. <b>Discord:</b> channel settings, Integrations, Webhooks, copy the webhook URL.</p>
        <label class="field mt"><span class="label">ntfy address</span><input class="input" name="ntfy_url" value="<?= h($push['kind'] === 'ntfy' ? $push['url'] : '') ?>" placeholder="https://ntfy.sh/my-sites-x7k2" autocomplete="off"></label>
        <label class="field mt"><span class="label">Telegram bot token<?= $push['token'] !== '' ? ' (saved; leave blank to keep it)' : '' ?></span><input class="input" type="password" name="tg_token" autocomplete="off" placeholder="123456789:AAH…"></label>
        <label class="field mt"><span class="label">Telegram chat number</span><input class="input" name="tg_chat" value="<?= h($push['chat']) ?>" placeholder="123456789" autocomplete="off"></label>
        <label class="field mt"><span class="label">Discord webhook address</span><input class="input" name="discord_url" value="<?= h($push['kind'] === 'discord' ? $push['url'] : '') ?>" placeholder="https://discord.com/api/webhooks/…" autocomplete="off"></label>
        <label class="field mt"><span class="label">Title of the public page</span><input class="input" name="title" value="<?= h(uc_setting('page_title', 'Service status')) ?>" maxlength="80"></label>
        <div class="actions mt"><button class="btn small" name="do" value="settings">Save</button><button class="btn small ghost" name="do" value="testmail">Send a test email</button><button class="btn small ghost" name="do" value="testpush">Send a test push</button></div>
    </form>
<?php }, ['nav' => $nav]);
