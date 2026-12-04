<?php
require __DIR__ . '/php/bootstrap.php';

if (is_logged_in()) {
    redirect(is_admin() ? 'admin_dashboard.php' : 'dashboard.php');
}

define('SEC1_DUMMY_HASH', '$2y$12$FyiC/xj9bHHRDpyEEyUsi.poYAZpnrdncj7QnTRtFX.L6pi3yeqvm');

$errors = [];
$formError = '';
$ipBlocked = false;
$ipSeconds = 0;
$lockSeconds = 0;

if (isset($_GET['restart'])) {
    unset($_SESSION['reset_flow']);
    redirect('forgot_password.php');
}

$ipState = ip_block_status($pdo, client_ip());
if ($ipState['blocked']) {
    $ipBlocked = true;
    $ipSeconds = (int) $ipState['seconds'];
}

$flow = $_SESSION['reset_flow'] ?? null;
$stage = is_array($flow) && ($flow['stage'] ?? '') === 'questions' ? 'questions' : 'identify';
$prefillUsername = isset($_GET['u']) ? trim((string) $_GET['u']) : '';

if (is_post()) {
    $step = post_string('step');

    if (!csrf_verify_or_reject($pdo, post_string('username'))) {
        $formError = 'Your session expired. Refresh the page and try again.';
    } elseif ($ipBlocked) {
        $formError = 'Too many failed attempts from your network. Please wait for the block to expire.';
    } elseif ($step === 'identify') {
        $prefillUsername = post_string('username');
        $captcha = post_string('captcha');

        if ($prefillUsername === '') {
            $errors['username'] = 'Username is required.';
        }
        if (!captcha_verify($captcha)) {
            $errors['captcha'] = 'CAPTCHA is incorrect. Please try again.';
            log_event($pdo, 'CAPTCHA_FAILED', $prefillUsername, null, 'Forgot Password CAPTCHA failed.');
        }

        if (!$errors) {
            $user = find_user_by_username($pdo, $prefillUsername);
            $questions = [];
            $fakeHashes = [];

            if ($user) {
                $stmt = $pdo->prepare(
                    'SELECT question_no, question_text FROM auth_answers
                      WHERE user_id = :id ORDER BY id ASC'
                );
                $stmt->execute([':id' => $user['id_number']]);

                foreach ($stmt->fetchAll() as $row) {
                    $questions[] = ['no' => (int) $row['question_no'], 'text' => (string) $row['question_text']];
                }
            }

            if (!$questions) {
                // Behave exactly as if the username existed: show the seeded
                // questions and use a hash that no answer can match.
                foreach ($seed['questions'] as $question) {
                    $questions[] = ['no' => (int) $question['no'], 'text' => (string) $question['text']];
                }
                $fakeHashes = [SEC1_DUMMY_HASH, SEC1_DUMMY_HASH, SEC1_DUMMY_HASH];
            }

            $_SESSION['reset_flow'] = [
                'stage'       => 'questions',
                'user_id'     => $user ? (string) $user['id_number'] : null,
                'username'    => $prefillUsername,
                'questions'   => array_slice($questions, 0, 3),
                'fake_hashes' => $fakeHashes,
                'started_at'  => time(),
            ];

            log_event(
                $pdo,
                'RESET_REQUESTED',
                $prefillUsername,
                $user ? (string) $user['id_number'] : null,
                'Forgot Password started; ' . (count($questions)) . ' question(s) displayed.'
            );

            redirect('forgot_password.php');
        }
    } elseif ($step === 'questions') {
        if (!is_array($flow) || ($flow['stage'] ?? '') !== 'questions') {
            set_flash('error', 'Please start the password reset again.');
            redirect('forgot_password.php');
        }

        $usernameTyped = (string) ($flow['username'] ?? '');
        $questions = is_array($flow['questions'] ?? null) ? $flow['questions'] : [];
        $indexRaw = post_string('question_index');
        $index = ctype_digit($indexRaw) ? (int) $indexRaw : -1;
        $answer = post_string('answer');
        $confirm = post_string('answer_confirm');

        $user = !empty($flow['user_id']) ? find_user_by_id($pdo, (string) $flow['user_id']) : null;
        if ($user) {
            $lock = account_lock_status($user);
            if ($lock['locked']) {
                $lockSeconds = (int) $lock['seconds'];
                $formError = 'This account is temporarily locked after repeated failed attempts.';
            }
        }

        if ($lockSeconds > 0) {
            // Render the countdown; the server refuses until the lock expires.
        } elseif (!isset($questions[$index])) {
            $errors['question_index'] = 'Choose one of your questions.';
        } else {
            if ($answer === '') {
                $errors['answer'] = 'Your Answer is required.';
            } elseif (text_length($answer) < 2 || text_length($answer) > 50) {
                $errors['answer'] = 'Your Answer must be 2 to 50 characters.';
            } elseif (!preg_match('/^[A-Za-z ]+$/', $answer)) {
                $errors['answer'] = 'Your Answer may contain letters and spaces only.';
            } elseif (strpos($answer, '  ') !== false) {
                $errors['answer'] = 'Double space is not allowed.';
            }

            if ($confirm === '') {
                $errors['answer_confirm'] = 'Please re-enter your answer.';
            } elseif ($answer !== $confirm) {
                $errors['answer_confirm'] = 'Answers do not match.';
            }

            if (!$errors) {
                $selected = $questions[$index];
                $storedHash = null;

                if ($user) {
                    $stmt = $pdo->prepare(
                        'SELECT answer_hash FROM auth_answers
                          WHERE user_id = :id AND question_no = :qno LIMIT 1'
                    );
                    $stmt->execute([':id' => $user['id_number'], ':qno' => (int) $selected['no']]);
                    $row = $stmt->fetch();
                    $storedHash = $row ? (string) $row['answer_hash'] : null;
                } elseif (!empty($flow['fake_hashes'][$index])) {
                    $storedHash = (string) $flow['fake_hashes'][$index];
                }

                $correct = $storedHash !== null && password_verify(strtolower($answer), $storedHash);

                if (!$correct) {
                    if ($user) {
                        $failure = register_account_failure($pdo, $user, $seed);

                        if ((int) $failure['alert_tier'] > 0) {
                            $tier = (int) $failure['alert_tier'];
                            log_event(
                                $pdo,
                                'LOCKOUT_TIER_' . $tier,
                                (string) $user['username'],
                                (string) $user['id_number'],
                                $failure['attempts'] . ' consecutive failures (Forgot Password answer); locked for ' . (int) $failure['locked_seconds'] . ' seconds.'
                            );
                            if (send_alert_email($user, $tier, (int) $failure['attempts'], client_ip(), client_agent())) {
                                log_event($pdo, 'ALERT_EMAIL_SENT', (string) $user['username'], (string) $user['id_number'], 'Lockout tier ' . $tier . ' alert email sent.');
                            }
                        }

                        $lockSeconds = (int) $failure['locked_seconds'];
                    }

                    log_event($pdo, 'LOGIN_FAILED', $usernameTyped, $user ? (string) $user['id_number'] : null, 'Forgot Password security answer was wrong.');
                    $ipState = register_ip_failure($pdo, client_ip(), $seed);
                    if ($ipState['blocked']) {
                        $ipBlocked = true;
                        $ipSeconds = (int) $ipState['seconds'];
                    }

                    $formError = 'The answer is incorrect.';
                } elseif ($user) {
                    $otp = otp_create($pdo, $user, 'reset', $seed);

                    unset($_SESSION['reset_flow']);
                    $_SESSION['pending_otp'] = [
                        'user_id'    => (string) $user['id_number'],
                        'purpose'    => 'reset',
                        'email'      => (string) $user['email'],
                        'username'   => (string) $user['username'],
                        'first_name' => (string) $user['first_name'],
                        'started_at' => time(),
                    ];

                    set_flash($otp['ok'] ? 'success' : 'error', $otp['message']);
                    redirect('otp.php');
                } else {
                    // The username did not exist. No OTP is sent, but the
                    // response is the same generic failure.
                    $formError = 'The answer is incorrect.';
                }
            }
        }
    }
}

// Refresh from the session after any POST.
$flow = $_SESSION['reset_flow'] ?? null;
$stage = is_array($flow) && ($flow['stage'] ?? '') === 'questions' ? 'questions' : 'identify';
$questions = $stage === 'questions' && is_array($flow['questions'] ?? null) ? $flow['questions'] : [];

$disabled = $ipBlocked || $lockSeconds > 0;

render_header('Forgot Password', 'forgot');
?>

<section class="panel form-panel form-narrow">
    <p class="eyebrow">Account recovery</p>
    <h1><?= $stage === 'questions' ? 'Answer your security question' : 'Forgot Password' ?></h1>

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
            This account is locked. Try again in
            <strong data-lockout-count><?= (int) $lockSeconds ?></strong> seconds.
        </div>
    <?php endif; ?>

    <?php if ($stage === 'identify'): ?>
        <p class="muted">
            Enter your username and the CAPTCHA. If the username exists, your three registered
            security questions appear next. We never say whether a username exists.
        </p>

        <form method="post" action="forgot_password.php" data-validate="forgot-identify" novalidate
              data-locked="<?= $disabled ? '1' : '0' ?>"
              data-lockout-seconds="<?= (int) $lockSeconds ?>"
              data-ip-seconds="<?= (int) $ipSeconds ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="step" value="identify">

            <div class="field">
                <label for="username">Username <span class="req">*</span></label>
                <input type="text" id="username" name="username" required maxlength="100"
                       autocomplete="username" value="<?= e(post_string('username', $prefillUsername)) ?>"
                       data-field="username">
                <?= form_error($errors, 'username') ?>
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

            <button type="submit" class="btn btn-wide" <?= $disabled ? 'disabled' : '' ?>>Continue</button>
        </form>
    <?php else: ?>
        <p class="muted">Choose the following question, then enter your answer twice.</p>

        <form method="post" action="forgot_password.php" data-validate="forgot-questions" novalidate
              data-locked="<?= $disabled ? '1' : '0' ?>"
              data-lockout-seconds="<?= (int) $lockSeconds ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="step" value="questions">

            <div class="field">
                <label for="question_index">Choose the following question <span class="req">*</span></label>
                <select id="question_index" name="question_index" required data-field="question_index">
                    <option value="">Select a question</option>
                    <?php foreach ($questions as $index => $question): ?>
                        <option value="<?= (int) $index ?>"<?= ((string) ($_POST['question_index'] ?? '') === (string) $index) ? ' selected' : '' ?>>
                            Q<?= (int) $question['no'] ?>: <?= e($question['text']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
                <?= form_error($errors, 'question_index') ?>
            </div>

            <div class="field">
                <label for="answer">Your Answer <span class="req">*</span></label>
                <input type="text" id="answer" name="answer" required maxlength="50" autocomplete="off"
                       data-field="answer">
                <?= form_error($errors, 'answer') ?>
            </div>

            <div class="field">
                <label for="answer_confirm">Re-enter Answer <span class="req">*</span></label>
                <input type="text" id="answer_confirm" name="answer_confirm" required maxlength="50"
                       autocomplete="off" data-field="answer_confirm">
                <?= form_error($errors, 'answer_confirm') ?>
            </div>

            <button type="submit" class="btn btn-wide" <?= $disabled ? 'disabled' : '' ?>>Submit answer</button>
            <p class="muted small"><a href="forgot_password.php?restart=1">Start over</a></p>
        </form>
    <?php endif; ?>
</section>

<?php render_footer(); ?>
