
<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

function render_header(string $title, string $page = ''): void
{
    $config = $GLOBALS['config'] ?? [];

    no_cache();

    $loggedIn = is_logged_in();
    $admin = is_admin();

    $home = $loggedIn
        ? ($admin ? 'admin_dashboard.php' : 'dashboard.php')
        : 'index.php';

    ?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>
        <?= e($title) ?> |
        <?= e($config['short_name'] ?? 'Barangay Health') ?>
    </title>

    <link rel="stylesheet" href="css/style.css">
</head>

<body
    data-page="<?= e($page) ?>"
    data-logged-in="<?= $loggedIn ? '1' : '0' ?>"
    <?= $loggedIn
        ? 'data-idle-seconds="' . (int) ($GLOBALS['sec1_idle_remaining'] ?? 0) . '"'
        : '' ?>
>

<div class="prospect">
    <?= e($config['prospect_name'] ?? 'Barangay Health and Vaccination Monitoring System') ?>
</div>

<div class="app-shell">

    <aside class="sidebar" aria-label="Sidebar navigation">

        <a class="brand sidebar-brand" href="<?= e($home) ?>">
            <span class="brand-mark">BH</span>

            <span class="brand-text">
                <?= e($config['short_name'] ?? 'Barangay Health') ?>
            </span>
        </a>

        <p class="sidebar-label">Navigation</p>

        <nav class="sidebar-nav">

            <a
                class="sidebar-link<?= (
                    $page === 'dashboard' ||
                    $page === 'admin' ||
                    $page === 'home'
                ) ? ' active' : '' ?>"
                href="<?= e($home) ?>"
            >
                <span class="sidebar-icon">⌂</span>
                <span><?= $loggedIn ? 'Dashboard' : 'Home' ?></span>
            </a>

            <?php if ($loggedIn && $admin): ?>

                <a
                    class="sidebar-link<?= $page === 'admin' ? ' active' : '' ?>"
                    href="admin_dashboard.php"
                >
                    <span class="sidebar-icon">◷</span>
                    <span>Monitoring</span>
                </a>

            <?php endif; ?>

            <?php if (!$loggedIn): ?>

                <a
                    class="sidebar-link<?= $page === 'register' ? ' active' : '' ?>"
                    href="register.php"
                >
                    <span class="sidebar-icon">✎</span>
                    <span>Register</span>
                </a>

                <a
                    class="sidebar-link<?= $page === 'login' ? ' active' : '' ?>"
                    href="login.php"
                >
                    <span class="sidebar-icon">→</span>
                    <span>Log-in</span>
                </a>

            <?php endif; ?>

            <a
                class="sidebar-link<?= $page === 'privacy' ? ' active' : '' ?>"
                href="privacy.php"
            >
                <span class="sidebar-icon">ⓘ</span>
                <span>Privacy Notice</span>
            </a>

        </nav>

        <div class="sidebar-footer">

            <?php if ($loggedIn): ?>

                <div class="sidebar-user">

                    <span class="sidebar-user-label">
                        Signed in as
                    </span>

                    <strong>
                        <?= e((string) (current_username() ?? 'User')) ?>
                    </strong>

                </div>

                <form
                    class="logout-form js-logout-form"
                    action="logout.php"
                    method="post"
                >

                    <?= csrf_field() ?>

                    <button
                        type="submit"
                        class="sidebar-link sidebar-link-button"
                    >
                        <span class="sidebar-icon">⎋</span>
                        <span>Log-out</span>
                    </button>

                </form>

            <?php else: ?>

                <p class="sidebar-user-label">
                    Secure barangay health portal
                </p>

            <?php endif; ?>

        </div>

    </aside>

    <div class="app-main">

        <main class="container">

<?php
    $flash = take_flash();

    if ($flash):
        $type = in_array(
            $flash['type'],
            ['success', 'error', 'info'],
            true
        ) ? $flash['type'] : 'info';
?>

    <div
        class="flash flash-<?= e($type) ?>"
        role="status"
    >
        <?= e($flash['message']) ?>
    </div>

<?php
    endif;
}

function render_footer(array $scripts = []): void
{
    $config = $GLOBALS['config'] ?? [];

?>

        </main>

        <footer class="site-footer">

            <div class="wrap">

                <p>
                    <?= e($config['copyright'] ?? 'All rights reserved.') ?>
                </p>

                <p class="footer-sub">
                    IT 107 · Information Assurance and Security 1 ·
                    Secure Registration, Authentication and Monitoring System
                </p>

            </div>

        </footer>

    </div>

</div>

<?php if (is_logged_in()): ?>

<div id="idle-warning" class="idle-warning" hidden>

    <div
        class="idle-box"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="idle-title"
    >

        <h2 id="idle-title">Still there?</h2>

        <p>
            Your session will end in
            <strong id="idle-count">60</strong>
            seconds because you have been idle.
        </p>

        <p class="idle-actions">

            <button
                type="button"
                class="btn btn-small"
                id="idle-stay"
            >
                Stay logged in
            </button>

            <button
                type="button"
                class="btn btn-small btn-outline"
                id="idle-logout"
            >
                Log out now
            </button>

        </p>

    </div>

</div>

<form
    id="auto-logout-form"
    action="logout.php"
    method="post"
    hidden
>
    <?= csrf_field() ?>
</form>

<?php endif; ?>

<script src="js/app.js" defer></script>
<script src="js/validation.js" defer></script>

<?php foreach ($scripts as $script): ?>

<script src="<?= e($script) ?>" defer></script>

<?php endforeach; ?>

</body>
</html>

<?php
}

function render_404(string $message = 'Page Not Found'): void
{
    http_response_code(404);

    render_header('Page Not Found', '');

    echo '<section class="panel">';

    echo '<p class="eyebrow">404</p>';

    echo '<h1>' . e($message) . '</h1>';

    echo '<p>The page you requested is not available. Start from the home page or log in again.</p>';

    echo '<p><a class="btn" href="index.php">Go to Home</a></p>';

    echo '</section>';

    render_footer();

    exit;
}

function form_error(array $errors, string $key): string
{
    return isset($errors[$key])
        ? '<span class="field-error" data-error-for="' . e($key) . '">' . e($errors[$key]) . '</span>'
        : '<span class="field-error" data-error-for="' . e($key) . '"></span>';
}

function field_error_text(array $errors, string $key): string
{
    return isset($errors[$key])
        ? e($errors[$key])
        : '';
}

function old_value(array $data, string $key, string $default = ''): string
{
    return e($data[$key] ?? $default);
}
