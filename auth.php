<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

function no_cache(): void
{
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
}

function current_user_id(): ?string
{
    return isset($_SESSION['user_id']) && is_string($_SESSION['user_id']) && $_SESSION['user_id'] !== ''
        ? $_SESSION['user_id']
        : null;
}

function current_username(): ?string
{
    return isset($_SESSION['username']) && is_string($_SESSION['username']) ? $_SESSION['username'] : null;
}

function is_logged_in(): bool
{
    return !empty($_SESSION['logged_in']) && current_user_id() !== null;
}

function is_admin(): bool
{
    return is_logged_in() && (($_SESSION['role'] ?? '') === 'admin');
}

function login_user_session(array $user): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_regenerate_id(true);
    }

    $_SESSION['user_id']       = (string) $user['id_number'];
    $_SESSION['username']      = (string) $user['username'];
    $_SESSION['role']          = (string) $user['role'];
    $_SESSION['logged_in']     = true;
    $_SESSION['logged_in_at']  = time();
    $_SESSION['last_activity'] = time();
    rotate_csrf();
}

function destroy_session(): void
{
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            [
                'expires'  => time() - 42000,
                'path'     => $params['path'],
                'domain'   => $params['domain'] ?? '',
                'secure'   => (bool) ($params['secure'] ?? false),
                'httponly' => (bool) ($params['httponly'] ?? true),
                'samesite' => $params['samesite'] ?? 'Lax',
            ]
        );
    }

    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
}

/**
 * Server-side idle timeout. Returns the remaining seconds so the page can
 * show the one-minute warning.
 */
function enforce_idle_timeout(): int
{
    global $seed;

    if (!is_logged_in()) {
        return 0;
    }

    $limit = 10; // Instructor override: auto-logout after 10 seconds idle
    $last = (int) ($_SESSION['last_activity'] ?? time());
    $remaining = $limit - (time() - $last);

    if ($remaining <= 0) {
        destroy_session();
        if (function_exists('set_flash')) {
            // A new session is needed before storing a flash message.
            if (session_status() !== PHP_SESSION_ACTIVE) {
                session_start();
            }
            set_flash('info', 'You were logged out automatically after being idle.');
        }
        redirect('login.php?timeout=1');
    }

    $_SESSION['last_activity'] = time();
    return $remaining;
}

function require_login(): void
{
    if (!is_logged_in()) {
        set_flash('error', 'Please log in first.');
        redirect('login.php');
    }
    no_cache();
}

function require_admin(PDO $pdo): void
{
    if (!is_logged_in()) {
        set_flash('error', 'Please log in first.');
        redirect('login.php');
    }

    if (!is_admin()) {
        log_event($pdo, 'ADMIN_ACCESS_DENIED', current_username(), current_user_id(), 'Non-admin opened ' . ($_SERVER['SCRIPT_NAME'] ?? 'admin page'));
        http_response_code(403);
        render_header('Access denied', 'admin');
        echo '<section class="panel">';
        echo '<h1>Access denied</h1>';
        echo '<p>You do not have permission to view this page.</p>';
        echo '<p><a class="btn" href="dashboard.php">Back to my dashboard</a></p>';
        echo '</section>';
        render_footer();
        exit;
    }

    no_cache();
}

function find_user_by_id(PDO $pdo, string $id): ?array
{
    $stmt = $pdo->prepare('SELECT * FROM users WHERE id_number = :id LIMIT 1');
    $stmt->execute([':id' => $id]);
    $user = $stmt->fetch();
    return $user ?: null;
}

function find_user_by_username(PDO $pdo, string $username): ?array
{
    $stmt = $pdo->prepare('SELECT * FROM users WHERE username = :username LIMIT 1');
    $stmt->execute([':username' => $username]);
    $user = $stmt->fetch();
    return $user ?: null;
}
