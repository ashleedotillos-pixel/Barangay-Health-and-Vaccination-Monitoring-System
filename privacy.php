<?php
require __DIR__ . '/php/bootstrap.php';

render_header('Privacy Notice', 'privacy');
?>

<section class="panel prose">
    <p class="eyebrow">Republic Act No. 10173 · Data Privacy Act of 2012</p>
    <h1>Privacy Notice</h1>
    <p>
        The <strong>Barangay Health and Vaccination Monitoring System</strong> collects personal
        information so residents can register, keep an account, and view health and vaccination
        information. This notice explains what is collected, why, how it is protected, how long it
        is kept, and who to contact.
    </p>

    <h2>What we collect</h2>
    <ul>
        <li><strong>Identity:</strong> ID Number, first name, middle name, family name and name extension.</li>
        <li><strong>Demographics:</strong> birthdate and calculated age.</li>
        <li><strong>Address:</strong> Purok/Street, Barangay, Municipality/City, Province, Country and ZIP Code.</li>
        <li><strong>Contact:</strong> email address, emergency contact number and username.</li>
        <li><strong>Health information:</strong> PhilHealth number, blood type and known allergies.</li>
        <li><strong>Security information:</strong> hashed password, hashed security answers, hashed one-time codes, activity logs and security flags.</li>
    </ul>

    <h2>Why we need each item</h2>
    <ul>
        <li>The ID Number identifies one account and prevents duplicate registration.</li>
        <li>Names, birthdate and address identify the resident and confirm that the account belongs to a real adult.</li>
        <li>Email is needed for account verification, log-in codes, password reset codes and security alerts.</li>
        <li>PhilHealth number, blood type and allergies are health information used by the barangay health service.</li>
        <li>Emergency contact is used only when health staff must reach someone for the account owner.</li>
        <li>Passwords, security answers and one-time codes are stored only as one-way hashes. They are never stored as readable text.</li>
        <li>The PhilHealth number is encrypted with AES-256 and is decrypted only to show it to its owner.</li>
    </ul>

    <h2>How it is protected</h2>
    <p>
        The system uses prepared database statements, output escaping, CSRF tokens, a CAPTCHA,
        server-side validation, account lockout, IP blocking, hashed one-time codes, hardened
        sessions, security headers, and an append-only activity log. The monitoring dashboard is
        read-only and available only to the administrator.
    </p>

    <h2>How long it is kept</h2>
    <p>
        Account records are kept while the account exists. One-time codes expire after the seeded
        number of minutes. Activity logs are kept for security monitoring and are never edited or
        deleted through the application.
    </p>

    <h2>Your choices</h2>
    <p>
        Registration requires consent to this notice. You may request correction of your details or
        ask the administrator about your record. Do not create an account if you do not agree to this
        notice.
    </p>

    <h2>Who to contact</h2>
    <p>
        Data Protection contact: <strong>Ashlee Dotillos</strong>,
        <a href="mailto:ashlee.dotillos@csucc.edu.ph">ashlee.dotillos@csucc.edu.ph</a>.
    </p>

    <p><a class="btn btn-outline" href="register.php">Back to registration</a></p>
</section>

<?php render_footer(); ?>
