<?php
require __DIR__ . '/php/bootstrap.php';

if (empty($_SESSION['pending_otp']) || !is_array($_SESSION['pending_otp'])) {
    render_404();
}

$pending = $_SESSION['pending_otp'];
$purpose = (string) ($pending['purpose'] ?? '');
if (!in_array($purpose, ['register', 'login', 'reset'], true)) {
    unset($_SESSION['pending_otp']);
    redirect('login.php');
}

$user = find_user_by_id($pdo, (string) ($pending['user_id'] ?? ''));
if (!$user) {
    unset($_SESSION['pending_otp']);
    render_404();
}

$error = '';
$info = '';
$resendInfo = otp_resend_info($pdo, (string) $user['id_number'], $purpose);
$latest = otp_latest($pdo, (string) $user['id_number'], $purpose);
$attemptsLeft = $latest ? max(0, 3 - (int) $latest['attempts']) : 0;
$expiresSeconds = $latest ? max(0, strtotime((string) $latest['expires_at']) - time()) : 0;
$success = false;

$purposeTitles = [
    'register' => 'Verify your email',
    'login'    => 'Two-step log-in',
    'reset'    => 'Confirm password reset',
];

if (is_post()) {
    $action = post_string('action');

    if (!csrf_verify_or_reject($pdo, (string) $user['username'])) {
        $error = 'Your session expired. Please try again.';
    } elseif ($action === 'cancel') {
        unset($_SESSION['pending_otp']);
        set_flash('info', 'The verification step was cancelled.');
        redirect('login.php');
    } elseif ($action === 'resend') {
        if (!$resendInfo['can_resend']) {
            if ($resendInfo['resends_left'] <= 0) {
                $error = 'You have used all 3 resends for the last 15 minutes. Please wait before requesting another code.';
            } else {
                $error = 'Please wait ' . (int) $resendInfo['wait_seconds'] . ' seconds before requesting another code.';
            }
        } else {
            $otp = otp_create($pdo, $user, $purpose, $seed);
            if ($otp['ok']) {
                set_flash('success', $otp['message']);
            } else {
                set_flash('error', $otp['message']);
            }
            redirect('otp.php');
        }
    } elseif ($action === 'verify') {
        $code = post_string('code');

        if (!preg_match('/^\d{6}$/', $code)) {
            $error = 'Enter the 6-digit code from your email.';
        } else {
            $result = otp_verify($pdo, (string) $user['id_number'], $purpose, $code);

            if ($result['ok']) {
                unset($_SESSION['pending_otp']);

                if ($purpose === 'register') {
                    $update = $pdo->prepare(
                        'UPDATE users SET email_verified = 1, verified_at = :verified_at, updated_at = :updated_at
                          WHERE id_number = :id'
                    );
                    $update->execute([
                        ':verified_at' => now(),
                        ':updated_at'  => now(),
                        ':id'          => $user['id_number'],
                    ]);

                    reset_account_failures($pdo, (string) $user['id_number']);
                    log_event($pdo, 'ACCOUNT_VERIFIED', (string) $user['username'], (string) $user['id_number'], 'Registration OTP accepted.');
                    redirect('login.php?verified=1');
                }

                if ($purpose === 'login') {
                    reset_account_failures($pdo, (string) $user['id_number']);

                    $update = $pdo->prepare('UPDATE users SET last_login_at = :last_login, updated_at = :updated_at WHERE id_number = :id');
                    $update->execute([
                        ':last_login' => now(),
                        ':updated_at' => now(),
                        ':id'         => $user['id_number'],
                    ]);

                    login_user_session($user);
                    log_event($pdo, 'LOGIN_SUCCESS', (string) $user['username'], (string) $user['id_number'], 'Password and OTP accepted.');
                    redirect(is_admin() ? 'admin_dashboard.php' : 'dashboard.php');
                }

                // Password reset: OTP accepted.
                $_SESSION['reset_verified_user_id'] = (string) $user['id_number'];
                $_SESSION['reset_verified_at'] = time();
                log_event($pdo, 'PASSWORD_RESET_VERIFIED', (string) $user['username'], (string) $user['id_number'], 'Reset OTP accepted.');
                redirect('change_password.php');
            }

            if ($result['reason'] === 'expired') {
                $error = 'This code has expired. Request a new code.';
            } elseif ($result['reason'] === 'cancelled') {
                $error = 'This code is no longer valid after three wrong entries. Request a new code.';
            } elseif ($result['reason'] === 'none') {
                $error = 'There is no active code. Request a new code.';
            } else {
                $error = 'Incorrect code. ' . (int) $result['attempts_left'] . ' attempt(s) left.';
            }

            $resendInfo = otp_resend_info($pdo, (string) $user['id_number'], $purpose);
            $latest = otp_latest($pdo, (string) $user['id_number'], $purpose);
            $attemptsLeft = $latest ? max(0, 3 - (int) $latest['attempts']) : 0;
            $expiresSeconds = $latest ? max(0, strtotime((string) $latest['expires_at']) - time()) : 0;
        }
    }
}

render_header($purposeTitles[$purpose] ?? 'One-time code', 'otp');
?>

<section class="panel form-panel form-narrow">
    <p class="eyebrow">Step 2 of 2</p>
    <h1><?= e($purposeTitles[$purpose] ?? 'One-time code') ?></h1>
    <p class="muted">
        A 6-digit code was sent to <strong><?= e(mask_email((string) $user['email'])) ?></strong>.
        It expires after <?= (int) $seed['otp_expiry'] ?> minutes.
    </p>

    <?php if ($error !== ''): ?>
        <div class="flash flash-error" role="alert"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if ($expiresSeconds > 0): ?>
        <p class="countdown-line">
            Code expires in <strong data-otp-count><?= (int) $expiresSeconds ?></strong> seconds.
        </p>
    <?php else: ?>
        <p class="countdown-line expired">This code is expired. Request a new one.</p>
    <?php endif; ?>

    <form method="post" action="otp.php" data-validate="otp" novalidate>
        <?= csrf_field() ?>

        <div class="field">
            <label for="code">6-digit code <span class="req">*</span></label>
            <input type="text" id="code" name="code" required maxlength="6" inputmode="numeric"
                   autocomplete="one-time-code" pattern="\d{6}" data-field="code" autofocus>
            <span class="field-hint">
                <?= $attemptsLeft > 0 ? (int) $attemptsLeft . ' attempt(s) left for this code.' : 'Request a new code to continue.' ?>
            </span>
        </div>

        <button type="submit" name="action" value="verify" class="btn btn-wide">Verify code</button>

        <div class="otp-actions">
            <button type="submit" name="action" value="resend" class="btn btn-small btn-outline"
                    data-resend-button
                    data-resend-wait="<?= (int) $resendInfo['wait_seconds'] ?>"
                    data-resends-left="<?= (int) $resendInfo['resends_left'] ?>"
                    <?= $resendInfo['can_resend'] ? '' : 'disabled' ?>>
                Resend code
            </button>
            <button type="submit" name="action" value="cancel" class="link-button">Cancel</button>
        </div>
        <p class="field-hint" data-resend-status>
            <?php if ($resendInfo['resends_left'] <= 0): ?>
                Resend limit reached (3 per 15 minutes).
            <?php elseif ($resendInfo['wait_seconds'] > 0): ?>
                You can resend in <?= (int) $resendInfo['wait_seconds'] ?> seconds.
            <?php else: ?>
                <?= (int) $resendInfo['resends_left'] ?> resend(s) left in the 15-minute window.
            <?php endif; ?>
        </p>
    </form>
</section>

<?php render_footer(); ?>
