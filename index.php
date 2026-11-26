<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

$db = uc_db();
$monitors = $db->query('SELECT * FROM monitors ORDER BY name COLLATE NOCASE')->fetchAll(PDO::FETCH_ASSOC);
$down = count(array_filter($monitors, fn($m) => $m['state'] === 'down'));
$title = uc_setting('page_title', 'Service status');
$incidents = $db->query('SELECT i.*, m.name FROM incidents i JOIN monitors m ON m.id = i.monitor ORDER BY i.started DESC LIMIT 15')->fetchAll(PDO::FETCH_ASSOC);
$lastRun = (int) uc_setting('last_run', '0');
$stale = $monitors && $lastRun && time() - $lastRun > 1800;

uc_page($title, function () use ($monitors, $down, $title, $incidents, $stale) {
    $all = !$monitors ? 'unknown' : ($down ? 'down' : 'up'); ?>
    <h1><?= h($title) ?></h1>
    <section class="banner <?= $all ?>">
        <?php if (!$monitors): ?>No services are being watched yet.
        <?php elseif ($stale): ?>Status is out of date. Checks have not run in the last half hour.
        <?php elseif ($down): ?><?= $down === 1 ? 'One service has a problem.' : "$down services have a problem." ?>
        <?php else: ?>All services are working.<?php endif; ?>
    </section>
    <?php foreach ($monitors as $m): $days = uc_daily((int) $m['id']); $u30 = uc_uptime((int) $m['id'], 30); ?>
    <article class="mon">
        <div class="mon-head">
            <h2><?= h($m['name']) ?></h2>
            <span class="badge <?= h($m['state']) ?>"><?= ['up' => 'Working', 'down' => 'Problem', 'unknown' => 'Waiting for first check'][$m['state']] ?? 'Unknown' ?></span>
        </div>
        <div class="strip" role="img" aria-label="Daily availability for the last 30 days">
            <?php foreach ($days as $d => $pct): $cls = $pct === null ? 'none' : ($pct >= 99.9 ? 'g' : ($pct >= 95 ? 'y' : 'r')); ?>
                <span class="day <?= $cls ?>" title="<?= h($d) ?>: <?= $pct === null ? 'no data' : h((string) $pct) . '%' ?>"></span>
            <?php endforeach; ?>
        </div>
        <p class="muted"><?= $u30 === null ? 'No data yet' : h((string) $u30) . '% working over the last 30 days' ?><?= $m['last_ms'] !== null ? ' &middot; answers in ' . (int) $m['last_ms'] . ' ms' : '' ?></p>
    </article>
    <?php endforeach; ?>
    <?php if ($incidents): ?>
    <h2 class="mt">Recent problems</h2>
    <?php foreach ($incidents as $i): ?>
    <article class="item <?= $i['ended'] ? 'pass' : 'fail' ?>">
        <h3><?= h($i['name']) ?> <?= $i['ended'] ? 'had a problem' : 'has a problem right now' ?></h3>
        <p><?= h(gmdate('j M Y, H:i', (int) $i['started'])) ?> UTC &middot; <?= $i['ended'] ? 'lasted ' . h(uc_duration((int) $i['ended'] - (int) $i['started'])) : 'still going' ?></p>
    </article>
    <?php endforeach; endif; ?>
<?php }, ['refresh' => 60, 'index' => true, 'footer' => 'Updates every minute.']);
