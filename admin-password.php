<?php
// Sets the admin password. Run on the server:  php admin-password.php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/core.php';
fwrite(STDOUT, 'New admin password (at least 12 characters): ');
system('stty -echo 2>/dev/null');
$pw = trim((string) fgets(STDIN));
system('stty echo 2>/dev/null');
echo "\n";
if (strlen($pw) < 12) { fwrite(STDERR, "Too short. Use at least 12 characters.\n"); exit(1); }
file_put_contents(uc_data_dir() . '/admin.hash', password_hash($pw, PASSWORD_DEFAULT));
@chmod(uc_data_dir() . '/admin.hash', 0600);
echo "Saved. You can now log in at admin.php\n";
