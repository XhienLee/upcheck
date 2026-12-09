<?php
// Run every few minutes:  */5 * * * * php /path/to/upcheck/cron.php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/lib.php';
$lock = uc_try_lock();
if (!$lock) { fwrite(STDERR, "Another run is still going.\n"); exit(0); }
set_time_limit(280);
echo uc_run_all() . " monitors checked\n";
