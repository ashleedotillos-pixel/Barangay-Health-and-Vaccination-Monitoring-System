<?php
require __DIR__ . '/php/bootstrap.php';
require_login();

$user = find_user_by_id($pdo, (string) current_user_id());
if (!$user) {
    destroy_session();
    redirect('login.php');
}

$philhealth = decrypt_sensitive((string) $user['philhealth_encrypted']);

$history = $pdo->prepare('SELECT created_at FROM password_history WHERE user_id = :id ORDER BY id DESC LIMIT 1');
$history->execute([':id' => $user['id_number']]);
$lastPasswordChange = $history->fetchColumn();

render_header('My Dashboard', 'dashboard');
?>

<section class="page-head">
    <div>
        <p class="eyebrow">My account</p>
        <h1>Welcome, <?= e($user['first_name']) ?>!</h1>
        <p class="muted">Your barangay health and vaccination account.</p>
    </div>
    <?php if (is_admin()): ?>
        <a class="btn btn-outline" href="admin_dashboard.php">Monitoring Dashboard</a>
    <?php endif; ?>
</section>

<section class="cards-4">
    <article class="stat-card">
        <p class="stat-label">Account status</p>
        <p class="stat-value stat-small"><?= ((int) $user['email_verified'] === 1) ? 'Verified' : 'Pending' ?></p>
    </article>
    <article class="stat-card">
        <p class="stat-label">Last log-in</p>
        <p class="stat-value stat-small"><?= e($user['last_login_at'] ? format_pht((string) $user['last_login_at']) : 'First session') ?></p>
    </article>
    <article class="stat-card">
        <p class="stat-label">Member since</p>
        <p class="stat-value stat-small"><?= e(format_pht((string) $user['created_at'])) ?></p>
    </article>
    <article class="stat-card">
        <p class="stat-label">Idle log-out</p>
        <p class="stat-value"><?= (int) $seed['idle_timeout'] ?> min</p>
    </article>
</section>

<div class="grid-2-cards">
    <section class="panel">
        <h2>Personal information</h2>
        <dl class="detail-list">
            <div><dt>ID Number</dt><dd><?= e($user['id_number']) ?></dd></div>
            <div><dt>Full name</dt><dd><?= e(trim($user['first_name'] . ' ' . ($user['middle_name'] ?? '') . ' ' . $user['family_name'] . ' ' . ($user['name_extension'] ?? ''))) ?></dd></div>
            <div><dt>Birthdate</dt><dd><?= e(date('F j, Y', strtotime((string) $user['birthdate']))) ?> (<?= (int) $user['age'] ?>)</dd></div>
            <div><dt>Email</dt><dd><?= e($user['email']) ?></dd></div>
            <div><dt>Username</dt><dd><?= e($user['username']) ?></dd></div>
        </dl>

        <h2>Address</h2>
        <p class="address-block">
            <?= e($user['purok_street']) ?><br>
            <?= e($user['barangay']) ?>, <?= e($user['municipality']) ?><br>
            <?= e($user['province']) ?>, <?= e($user['country']) ?> <?= e($user['zip_code']) ?>
        </p>
    </section>

    <section class="panel">
        <h2>Health information</h2>
        <dl class="detail-list">
            <div><dt>PhilHealth Number</dt><dd><?= e($philhealth !== '' ? $philhealth : 'Unavailable') ?></dd></div>
            <div><dt>Blood Type</dt><dd><?= e($user['blood_type']) ?></dd></div>
            <div><dt>Emergency Contact</dt><dd><?= e($user['emergency_contact']) ?></dd></div>
            <div><dt>Known Allergies</dt><dd><?= e($user['allergies'] ?: 'None recorded') ?></dd></div>
        </dl>
        <p class="field-hint">
            Your PhilHealth Number is stored with AES-256 encryption and is decrypted only for you.
        </p>

        <h2>Account security</h2>
        <dl class="detail-list">
            <div><dt>Last password change</dt><dd><?= e($lastPasswordChange ? format_pht((string) $lastPasswordChange) : 'Unknown') ?></dd></div>
            <div><dt>OTP expiry</dt><dd><?= (int) $seed['otp_expiry'] ?> minutes</dd></div>
            <div><dt>Password rule</dt><dd>At least <?= (int) $seed['password_min'] ?> characters; last 3 passwords blocked</dd></div>
            <div><dt>Login protection</dt><dd>Cooldown after 1st, 2nd and 3rd failed attempt (15s/30s/60s)</dd></div>
        </dl>
        <p class="field-hint">Passwords, security answers and one-time codes are stored only as hashes.</p>
    </section>
</div>

<section class="panel">
    <h2>Vaccination record</h2>
    <p class="muted">
        Barangay health staff maintain vaccination schedules. This portal keeps your account and
        health details protected; contact the barangay health center for schedule changes.
    </p>
    <p class="field-hint">
        If you notice activity that is not yours, use the log-out button, then reset your password
        from the log-in page.
    </p>
</section>

<?php render_footer(); ?>
