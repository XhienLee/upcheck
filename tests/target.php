<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (is_file(sys_get_temp_dir() . '/upcheck-test-down') && $path === '/flaky') { http_response_code(503); echo 'down'; return; }
match ($path) {
    '/ok' => print('<h1>Hello world</h1>'),
    '/err' => (http_response_code(500) ?? print('broken')),
    '/slow' => (sleep(4) ?? print('slow')),
    '/redir' => header('Location: /ok', true, 302),
    '/flaky' => print('fine'),
    default => (http_response_code(404) ?? print('nope')),
};
