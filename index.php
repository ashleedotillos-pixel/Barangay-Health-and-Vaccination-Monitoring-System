<?php
require __DIR__ . '/php/bootstrap.php';

if (is_logged_in()) {
    redirect(is_admin() ? 'admin_dashboard.php' : 'dashboard.php');
}

render_header('Home', 'home');
?>

<section class="hero">
    <p class="eyebrow">Secure Registration, Authentication and Monitoring System</p>
    <h1>Barangay Health and Vaccination Monitoring System</h1>
    <p class="hero-text">
        A protected portal for barangay health records and vaccination information.
        Accounts are verified by email, protected by a one-time code at every log-in,
        and monitored against real attacks.
    </p>
    <p class="hero-actions">
        <a class="btn" href="register.php">Create an account</a>
        <a class="btn btn-outline" href="login.php">Log in</a>
    </p>
</section>

<section class="cards-3">
    <article class="card">
        <h2>Verified accounts</h2>
        <p>Every account is activated only after a 6-digit code sent to its email inbox is accepted.</p>
    </article>
    <article class="card">
        <h2>Two-step log-in</h2>
        <p>Your password alone is not enough. A one-time code creates the session, and repeated failures lock the account.</p>
    </article>
    <article class="card">
        <h2>Monitored security</h2>
        <p>Failed attempts, blocked addresses and security alerts are recorded for the administrator's monitoring dashboard.</p>
    </article>
</section>

<section class="panel">
    <h2>What this system stores</h2>
    <p>
        Contact details, address, birthdate, PhilHealth number, blood type, emergency contact and
        allergy notes. The PhilHealth number is encrypted in the database. Read the
        <a href="privacy.php">Privacy Notice</a> before registering.
    </p>
</section>

<?php render_footer(); ?>
