<?php
/**
 * Shared bootstrap for every page. Include this file first:
 *   require __DIR__ . '/php/bootstrap.php';
 */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    http_response_code(404);
    exit('Page Not Found');
}

define('SEC1_APP', true);

$configCandidates = [
    dirname(__DIR__, 3) . '/sec1_config/config.php', // C:\xampp\sec1_config\config.php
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
    http_response_code(500);
    exit('Configuration file not found. Read README.md.');
}

$GLOBALS['config'] = $config;

date_default_timezone_set((string) ($config['timezone'] ?? 'Asia/Manila'));

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', (string) $config['error_log']);

if (!is_dir(dirname((string) $config['error_log']))) {
    @mkdir(dirname((string) $config['error_log']), 0775, true);
}

/* --------------------------------------------------------------------------
 * Security headers (protection 12)
 * -------------------------------------------------------------------------- */
if (!headers_sent()) {
    header_remove('X-Powered-By');
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    header("Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'");

    $isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && strtolower((string) $_SERVER['HTTPS']) !== 'off';
    if ($isHttps) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}

/* --------------------------------------------------------------------------
 * Session hardening (protection 6)
 * -------------------------------------------------------------------------- */
if (session_status() !== PHP_SESSION_ACTIVE) {
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Lax');

    $isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && strtolower((string) $_SERVER['HTTPS']) !== 'off';

    session_name('SEC1SESSION');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
}

/* --------------------------------------------------------------------------
 * Shared code
 * -------------------------------------------------------------------------- */
require_once __DIR__ . '/functions.php';
require_once __DIR__ . '/seed.php';
require_once __DIR__ . '/log.php';
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/captcha.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/mailer.php';
require_once __DIR__ . '/otp.php';
require_once __DIR__ . '/layout.php';
require_once __DIR__ . '/validation.php';

$seed = seed_params($config);
$GLOBALS['seed'] = $seed;

/* --------------------------------------------------------------------------
 * Database (prepared statements only)
 * -------------------------------------------------------------------------- */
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
} catch (Throwable $e) {
    error_log('Database connection failed: ' . $e->getMessage());
    http_response_code(500);
    exit('The system is temporarily unavailable. Please try again later.');
}

/* --------------------------------------------------------------------------
 * Idle timeout. JSON endpoints set SEC1_API and handle their own response.
 * -------------------------------------------------------------------------- */
if (!defined('SEC1_API') && is_logged_in()) {
    $GLOBALS['sec1_idle_remaining'] = enforce_idle_timeout();
}

/* --------------------------------------------------------------------------
 * Last-resort error handling: users never see PHP or SQL errors.
 * -------------------------------------------------------------------------- */
set_exception_handler(function (Throwable $e): void {
    error_log('Unhandled exception: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/html; charset=utf-8');
    }
    echo '<!doctype html><html><head><meta charset="utf-8"><title>Something went wrong</title>'
        . '<link rel="stylesheet" href="css/style.css"></head><body>'
        . '<main class="container"><section class="panel">'
        . '<h1>Something went wrong</h1><p>Please try again later.</p>'
        . '</section></main></body></html>';
});

register_shutdown_function(function (): void {
    $error = error_get_last();
    if ($error && in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
        error_log('Fatal error: ' . $error['message'] . ' in ' . $error['file'] . ':' . $error['line']);
    }
});

