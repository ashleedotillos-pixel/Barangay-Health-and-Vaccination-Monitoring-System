<?php
/**
 * CLI-only bootstrap. Never reachable from the browser.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit('Page Not Found');
}

define('SEC1_APP', true);

$configCandidates = [
    dirname(__DIR__, 3) . '/sec1_config/config.php',
    dirname(__DIR__) . '/config.php',
];

$config = null;
foreach ($configCandidates as $candidate) {
    if (is_file($candidate)) {
        $config = require $candidate;
        break;
    }
}

if (!is_array($config)) {
    fwrite(STDERR, "Configuration file not found.\n");
    exit(1);
}

$GLOBALS['config'] = $config;
date_default_timezone_set((string) ($config['timezone'] ?? 'Asia/Manila'));
error_reporting(E_ALL);
ini_set('display_errors', '1');
ini_set('log_errors', '1');
ini_set('error_log', (string) $config['error_log']);

require_once __DIR__ . '/functions.php';
require_once __DIR__ . '/seed.php';
require_once __DIR__ . '/log.php';
require_once __DIR__ . '/security.php';

$seed = seed_params($config);
$GLOBALS['seed'] = $seed;

try {
    $db = $config['db'];
    $dsn = 'mysql:host=' . $db['host'] . ';dbname=' . $db['name'] . ';charset=' . $db['charset'];
    $pdo = new PDO($dsn, (string) $db['user'], (string) $db['pass'], [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    $pdo->exec("SET time_zone = '+08:00'");
    $GLOBALS['pdo'] = $pdo;

    // Optional maintenance connection (db_admin). Falls back to the app
    // account when it is not configured. Only the CLI setup scripts use it.
    $admin = is_array($config['db_admin'] ?? null) ? $config['db_admin'] : [];
    $adminUser = (string) ($admin['user'] ?? '');
    if ($adminUser !== '') {
        $adminPdo = new PDO($dsn, $adminUser, (string) ($admin['pass'] ?? ''), [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
        $adminPdo->exec("SET time_zone = '+08:00'");
    } else {
        $adminPdo = $pdo;
    }
    $GLOBALS['adminPdo'] = $adminPdo;
} catch (Throwable $e) {
    fwrite(STDERR, 'Database connection failed: ' . $e->getMessage() . "\n");
    exit(1);
}

