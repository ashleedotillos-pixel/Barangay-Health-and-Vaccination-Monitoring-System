<?php
require __DIR__ . '/php/bootstrap.php';

if (is_logged_in()) {
    redirect(is_admin() ? 'admin_dashboard.php' : 'dashboard.php');
}

const DUMMY_PASSWORD_HASH = '$2y$12$FyiC/xj9bHHRDpyEEyUsi.poYAZpnrdncj7QnTRtFX.L6pi3yeqvm';

$errors = [];
$formError = '';
$username = '';
$showForgot = false;
$lockSeconds = 0;
$ipSeconds = 0;
$ipBlocked = false;

$ipState = ip_block_status($pdo, client_ip());
if ($ipState['blocked']) {
    $ipBlocked = true;
    $ipSeconds = (int) $ipState['seconds'];
}

if (is_post()) {
    $username = post_string('username');
    $usernameLog = post_raw('username');
    $password = post_raw('password');
    $captcha = post_string('captcha');

    if (!csrf_verify_or_reject($pdo, $username)) {
        $formError = 'Your session expired. Refresh the page and try again.';
    } elseif ($ipBlocked) {
        $formError = 'Too many failed attempts from your network. Please wait for the block to expire.';
    } else {
        if ($username === '') {
            $errors['username'] = 'Username is required.';
        }
        if ($password === '') {
            $errors['password'] = 'Password is required.';
        }

        if (!captcha_verify($captcha)) {
            $errors['captcha'] = 'CAPTCHA is incorrect. Please try again.';
            log_event($pdo, 'CAPTCHA_FAILED', $usernameLog, null, 'Login CAPTCHA failed.');
        }

        if (!$errors) {
            $user = find_user_by_username($pdo, $username);

            if (!$user) {
                // Same work as a real verification so timing does not reveal
                // whether the username exists.
                password_verify($password, DUMMY_PASSWORD_HASH);

                log_event($pdo, 'LOGIN_FAILED', $usernameLog, null, 'Username not found.');
                $ipState = register_ip_failure($pdo, client_ip(), $seed);
                $formError = 'Invalid username or password.';

                if ($ipState['blocked']) {
                    $ipBlocked = true;
                    $ipSeconds = (int) $ipState['seconds'];
                }
            } else {
                $lock = account_lock_status($user);

                if ($lock['locked']) {
                    $lockSeconds = (int) $lock['seconds'];
                    $showForgot = (int) $user['failed_attempts'] >= (int) $seed['forgot_after'];
                    $formError = 'This account is temporarily locked after repeated failed attempts.';
                } else {
                    if (!password_verify($password, (string) $user['password_hash'])) {
                        $failure = register_account_failure($pdo, $user, $seed);
                        log_event($pdo, 'LOGIN_FAILED', $usernameLog, (string) $user['id_number'], 'Wrong password.');

                        $ipState = register_ip_failure($pdo, client_ip(), $seed);

                        if ((int) $failure['alert_tier'] > 0) {
                            $tier = (int) $failure['alert_tier'];
                            log_event(
                                $pdo,
                                'LOCKOUT_TIER_' . $tier,
                                $usernameLog,
                                (string) $user['id_number'],
                                $failure['attempts'] . ' consecutive failures; locked for ' . (int) $failure['locked_seconds'] . ' seconds.'
                            );

                            if (send_alert_email($user, $tier, (int) $failure['attempts'], client_ip(), client_agent())) {
                                log_event($pdo, 'ALERT_EMAIL_SENT', $usernameLog, (string) $user['id_number'], 'Lockout tier ' . $tier . ' alert email sent.');
                            }
                        }

                        $lockSeconds = (int) $failure['locked_seconds'];
                        $showForgot = (int) $failure['attempts'] >= (int) $seed['forgot_after'];
                        $formError = 'Invalid username or password.';

                        if ($ipState['blocked']) {
                            $ipBlocked = true;
                            $ipSeconds = (int) $ipState['seconds'];
                        }
                    } else {
                        if ((int) $user['email_verified'] !== 1) {
                            $otp = otp_create($pdo, $user, 'register', $seed);
                            $_SESSION['pending_otp'] = [
                                'user_id'    => (string) $user['id_number'],
                                'purpose'    => 'register',
                                'email'      => (string) $user['email'],
                                'username'   => (string) $user['username'],
                                'first_name' => (string) $user['first_name'],
                                'started_at' => time(),
                            ];
                            set_flash($otp['ok'] ? 'info' : 'error', $otp['ok'] ? 'Your email is not verified yet. A new code was sent.' : $otp['message']);
                            redirect('otp.php');
                        }

                        $otp = otp_create($pdo, $user, 'login', $seed);
                        $_SESSION['pending_otp'] = [
                            'user_id'    => (string) $user['id_number'],
                            'purpose'    => 'login',
                            'email'      => (string) $user['email'],
                            'username'   => (string) $user['username'],
                            'first_name' => (string) $user['first_name'],
                            'started_at' => time(),
                        ];

                        set_flash($otp['ok'] ? 'success' : 'error', $otp['message']);
                        redirect('otp.php');
                    }
                }
            }
        }

        // Refresh the IP block state for display after this request.
        $ipState = ip_block_status($pdo, client_ip());
        if ($ipState['blocked']) {
            $ipBlocked = true;
            $ipSeconds = (int) $ipState['seconds'];
        }
    }
}

$disabled = $ipBlocked || $lockSeconds > 0;

render_header('Log in', 'login');
?>

<section class="panel form-panel form-narrow">
    <p class="eyebrow">Protected log-in</p>
    <h1>Welcome back</h1>
    <p class="muted">Your password and a 6-digit email code are both required.</p>

    <?php if (isset($_GET['loggedout'])): ?>
        <div class="flash flash-success" role="status">You have been logged out.</div>
    <?php endif; ?>
    <?php if (isset($_GET['verified'])): ?>
        <div class="flash flash-success" role="status">Your account is verified. You can now log in.</div>
    <?php endif; ?>
    <?php if (isset($_GET['timeout'])): ?>
        <div class="flash flash-info" role="status">Your session ended because you were idle.</div>
    <?php endif; ?>
    <?php if ($formError !== ''): ?>
        <div class="flash flash-error" role="alert"><?= e($formError) ?></div>
    <?php endif; ?>

    <?php if ($ipBlocked): ?>
        <div class="flash flash-error" role="alert">
            Too many failed attempts from your network. Try again in
            <strong data-ip-count><?= (int) $ipSeconds ?></strong> seconds.
        </div>
    <?php elseif ($lockSeconds > 0): ?>
        <div class="flash flash-error" role="alert">
            Too many failed attempts. Try again in
            <strong data-lockout-count><?= (int) $lockSeconds ?></strong> seconds.
        </div>
    <?php endif; ?>

    <form method="post" action="login.php" data-validate="login" novalidate
          data-locked="<?= $disabled ? '1' : '0' ?>"
          data-lockout-seconds="<?= (int) $lockSeconds ?>"
          data-ip-seconds="<?= (int) $ipSeconds ?>">
        <?= csrf_field() ?>

        <div class="field">
            <label for="username">Username <span class="req">*</span></label>
            <input type="text" id="username" name="username" required maxlength="100" autocomplete="username"
                   value="<?= e($username) ?>" data-field="username">
            <?= form_error($errors, 'username') ?>
        </div>

        <div class="field">
            <label for="password">Password <span class="req">*</span></label>
            <div class="input-with-button">
                <input type="password" id="password" name="password" required maxlength="64"
                       autocomplete="current-password" data-field="password">
                <button type="button" class="input-button" data-toggle-password="password">Show</button>
            </div>
            <?= form_error($errors, 'password') ?>
        </div>

        <div class="field">
            <label for="captcha">CAPTCHA <span class="req">*</span></label>
            <div class="captcha-row">
                <img src="<?= e(captcha_image_src()) ?>" alt="CAPTCHA image" width="220" height="70" data-captcha-image>
                <div class="captcha-controls">
                    <button type="button" class="btn btn-small btn-outline" data-captcha-refresh>New image</button>
                    <input type="text" id="captcha" name="captcha" required maxlength="6" autocomplete="off"
                           autocapitalize="characters" data-field="captcha">
                    <?= form_error($errors, 'captcha') ?>
                </div>
            </div>
        </div>

        <button type="submit" class="btn btn-wide" data-login-submit <?= $disabled ? 'disabled' : '' ?>>Log in</button>

        <?php if ($showForgot): ?>
            <p class="forgot-row">
                <a href="forgot_password.php?u=<?= e(rawurlencode($username)) ?>">Forgot Password? Reset Here</a>
            </p>
        <?php endif; ?>

        <p class="muted small">
            No account yet?
            <?php if ($disabled): ?>
                <span class="link-button is-disabled" data-register-link aria-disabled="true">Please register here</span>.
            <?php else: ?>
                <a href="register.php" data-register-link>Please register here</a>.
            <?php endif; ?>
        </p>
    </form>
</section>

<?php render_footer(); ?>
