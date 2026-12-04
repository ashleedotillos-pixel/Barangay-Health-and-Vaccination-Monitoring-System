<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

function e($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function now(): string
{
    return date('Y-m-d H:i:s');
}

function client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
}

function client_agent(): string
{
    $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown');
    if (function_exists('mb_substr')) {
        return mb_substr($ua, 0, 255, 'UTF-8');
    }
    return substr($ua, 0, 255);
}

function redirect(string $path): void
{
    header('Location: ' . $path);
    exit;
}

function is_post(): bool
{
    return ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST';
}

function post_string(string $key, string $default = ''): string
{
    $value = $_POST[$key] ?? $default;
    return is_string($value) ? trim($value) : $default;
}

function post_raw(string $key, string $default = ''): string
{
    $value = $_POST[$key] ?? $default;
    return is_string($value) ? $value : $default;
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function csrf_verify_or_reject(PDO $pdo, ?string $usernameTyped = null): bool
{
    $token = $_POST['csrf_token'] ?? '';
    if (
        !is_string($token) ||
        empty($_SESSION['csrf_token']) ||
        !is_string($_SESSION['csrf_token']) ||
        !hash_equals($_SESSION['csrf_token'], $token)
    ) {
        log_event($pdo, 'CSRF_REJECTED', $usernameTyped, current_user_id(), 'Invalid or missing CSRF token on ' . ($_SERVER['SCRIPT_NAME'] ?? 'unknown page'));
        return false;
    }
    return true;
}

function rotate_csrf(): void
{
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function json_response(array $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    exit;
}

function set_flash(string $type, string $message): void
{
    $_SESSION['flash'] = ['type' => $type, 'message' => $message];
}

function take_flash(): ?array
{
    if (!empty($_SESSION['flash']) && is_array($_SESSION['flash'])) {
        $flash = $_SESSION['flash'];
        unset($_SESSION['flash']);
        return $flash;
    }
    return null;
}

function mask_email(string $email): string
{
    $parts = explode('@', $email, 2);
    if (count($parts) !== 2) {
        return 'your email';
    }
    $name = $parts[0];
    $first = function_exists('mb_substr') ? mb_substr($name, 0, 1, 'UTF-8') : substr($name, 0, 1);
    return $first . str_repeat('*', max(1, strlen($name) - 1)) . '@' . $parts[1];
}

function password_strength(string $password, int $minLength): array
{
    $length = strlen($password);
    $classes = 0;
    if (preg_match('/[a-z]/', $password)) {
        $classes++;
    }
    if (preg_match('/[A-Z]/', $password)) {
        $classes++;
    }
    if (preg_match('/[0-9]/', $password)) {
        $classes++;
    }
    if (preg_match('/[^A-Za-z0-9]/', $password)) {
        $classes++;
    }

    if ($length < $minLength) {
        return ['label' => 'Weak', 'classes' => $classes, 'length' => $length];
    }

    $strongLength = max($minLength, 12);
    if ($length >= $strongLength && $classes === 4) {
        return ['label' => 'Strong', 'classes' => $classes, 'length' => $length];
    }

    if ($classes >= 3) {
        return ['label' => 'Medium', 'classes' => $classes, 'length' => $length];
    }

    return ['label' => 'Weak', 'classes' => $classes, 'length' => $length];
}

function age_from_birthdate(string $birthdate): ?int
{
    $date = DateTimeImmutable::createFromFormat('!Y-m-d', $birthdate);
    if (!$date || $date->format('Y-m-d') !== $birthdate) {
        return null;
    }
    $today = new DateTimeImmutable('today');
    if ($date > $today) {
        return null;
    }
    return $today->diff($date)->y;
}

function format_pht(?string $datetime): string
{
    if (!$datetime) {
        return '—';
    }
    $ts = strtotime($datetime);
    if ($ts === false) {
        return '—';
    }
    return date('M j, Y g:i A', $ts) . ' PHT';
}

function app_url(array $config, string $path = ''): string
{
    return rtrim((string) $config['app_url'], '/') . '/' . ltrim($path, '/');
}
