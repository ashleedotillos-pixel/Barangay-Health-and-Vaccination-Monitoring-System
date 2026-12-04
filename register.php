<?php
require __DIR__ . '/php/bootstrap.php';

if (is_logged_in()) {
    redirect(is_admin() ? 'admin_dashboard.php' : 'dashboard.php');
}

$errors = [];
$old = [];
$formError = '';

if (is_post()) {
    $old = $_POST;
    $usernameTyped = post_string('username');

    if (!csrf_verify_or_reject($pdo, $usernameTyped)) {
        $formError = 'Your session expired. Refresh the page and try again.';
    } elseif (!empty($_POST['website'])) {
        // Honeypot: a bot filled a field that people never see. Refuse silently.
        log_event($pdo, 'CAPTCHA_FAILED', $usernameTyped, null, 'Registration honeypot field was filled.');
        redirect('index.php');
    } else {
        if (!captcha_verify(post_string('captcha'))) {
            $errors['captcha'] = 'CAPTCHA is incorrect. Please try again.';
            log_event($pdo, 'CAPTCHA_FAILED', $usernameTyped, null, 'Registration CAPTCHA failed.');
        }

        [$clean, $fieldErrors] = validate_registration($pdo, $_POST, $seed);
        $errors += $fieldErrors;

        if (!$errors) {
            try {
                $pdo->beginTransaction();

                $passwordHash = password_hash((string) $_POST['password'], PASSWORD_BCRYPT, [
                    'cost' => (int) $config['password_cost'],
                ]);

                $insert = $pdo->prepare(
                    'INSERT INTO users
                        (id_number, username, first_name, middle_name, family_name, name_extension,
                         birthdate, age, purok_street, barangay, municipality, province, country, zip_code,
                         email, password_hash, role, email_verified, verified_at, consent_at,
                         philhealth_encrypted, blood_type, emergency_contact, allergies,
                         failed_attempts, lockout_tier, locked_until, last_login_at, created_at, updated_at)
                     VALUES
                        (:id, :username, :first, :middle, :family, :extension,
                         :birthdate, :age, :purok, :barangay, :municipality, :province, :country, :zip,
                         :email, :hash, \'user\', 0, NULL, :consent_at,
                         :philhealth, :blood, :emergency, :allergies,
                         0, 0, NULL, NULL, :created_at, :updated_at)'
                );

                $insert->execute([
                    ':id'          => $clean['id_number'],
                    ':username'    => $clean['username'],
                    ':first'       => $clean['first_name'],
                    ':middle'      => $clean['middle_name'] !== '' ? $clean['middle_name'] : null,
                    ':family'      => $clean['family_name'],
                    ':extension'   => $clean['name_extension'] !== '' ? $clean['name_extension'] : null,
                    ':birthdate'   => $clean['birthdate'],
                    ':age'         => $clean['age'],
                    ':purok'       => $clean['purok_street'],
                    ':barangay'    => $clean['barangay'],
                    ':municipality'=> $clean['municipality'],
                    ':province'    => $clean['province'],
                    ':country'     => $clean['country'],
                    ':zip'         => $clean['zip_code'],
                    ':email'       => $clean['email'],
                    ':hash'        => $passwordHash,
                    ':consent_at'  => now(),
                    ':philhealth'  => encrypt_sensitive($clean['philhealth_no']),
                    ':blood'       => $clean['blood_type'],
                    ':emergency'   => $clean['emergency_contact'],
                    ':allergies'   => $clean['allergies'],
                    ':created_at'  => now(),
                    ':updated_at'  => now(),
                ]);

                $answerInsert = $pdo->prepare(
                    'INSERT INTO auth_answers (user_id, question_no, question_text, answer_hash, created_at)
                     VALUES (:id, :qno, :qtext, :hash, :created_at)'
                );

                foreach ($seed['questions'] as $index => $question) {
                    $answer = (string) $clean['answer_' . ($index + 1)];
                    $answerInsert->execute([
                        ':id'         => $clean['id_number'],
                        ':qno'        => $question['no'],
                        ':qtext'      => $question['text'],
                        ':hash'       => password_hash(strtolower($answer), PASSWORD_BCRYPT, ['cost' => (int) $config['password_cost']]),
                        ':created_at' => now(),
                    ]);
                }

                add_password_history($pdo, $clean['id_number'], $passwordHash);

                $pdo->commit();

                log_event($pdo, 'REGISTERED', $clean['username'], $clean['id_number'], 'New account saved; email verification pending.');

                $otp = otp_create($pdo, [
                    'id_number' => $clean['id_number'],
                    'username'  => $clean['username'],
                    'first_name'=> $clean['first_name'],
                    'email'     => $clean['email'],
                ], 'register', $seed);

                $_SESSION['pending_otp'] = [
                    'user_id'    => $clean['id_number'],
                    'purpose'    => 'register',
                    'email'      => $clean['email'],
                    'username'   => $clean['username'],
                    'first_name' => $clean['first_name'],
                    'started_at' => time(),
                ];

                set_flash($otp['ok'] ? 'success' : 'error', $otp['message']);
                redirect('otp.php');
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                error_log('Registration failed: ' . $e->getMessage());

                if ($e instanceof PDOException && $e->getCode() === '23000') {
                    $formError = 'One of your unique details (ID Number, username or email) is already registered.';
                } else {
                    $formError = 'We could not save your account. Please try again.';
                }
            }
        }
    }
}

$ageValue = '';
if (!empty($old['birthdate'])) {
    $parsedAge = age_from_birthdate((string) $old['birthdate']);
    $ageValue = $parsedAge !== null ? (string) $parsedAge : '';
}

render_header('Register', 'register');
?>

<section class="panel form-panel">
    <p class="eyebrow">Secure registration</p>
    <h1>Create your account</h1>
    <p class="muted">
        All fields marked <span class="req">*</span> are required. Every field is validated in the
        browser and again on the server. Read the <a href="privacy.php">Privacy Notice</a>.
    </p>

    <?php if ($formError !== ''): ?>
        <div class="flash flash-error" role="alert"><?= e($formError) ?></div>
    <?php endif; ?>

    <form method="post" action="register.php" data-validate="register" novalidate>
        <?= csrf_field() ?>

        <div class="hp-field" aria-hidden="true">
            <label for="website">Website</label>
            <input type="text" id="website" name="website" tabindex="-1" autocomplete="off">
        </div>

        <fieldset>
            <legend>Identity</legend>

            <div class="grid-2">
                <div class="field">
                    <label for="id_number">ID Number <span class="req">*</span></label>
                    <input type="text" id="id_number" name="id_number" placeholder="xxxx-xxxx" maxlength="9"
                           inputmode="numeric" autocomplete="off" required
                           value="<?= old_value($old, 'id_number') ?>" data-field="id_number">
                    <?= form_error($errors, 'id_number') ?>
                </div>

                <div class="field">
                    <label for="birthdate">Birthdate <span class="req">*</span></label>
                    <input type="date" id="birthdate" name="birthdate" required
                           max="<?= date('Y-m-d') ?>" value="<?= old_value($old, 'birthdate') ?>"
                           data-field="birthdate">
                    <?= form_error($errors, 'birthdate') ?>
                </div>
            </div>

            <div class="grid-2">
                <div class="field">
                    <label for="first_name">First Name <span class="req">*</span></label>
                    <input type="text" id="first_name" name="first_name" required maxlength="<?= (int) $seed['name_max'] ?>"
                           value="<?= old_value($old, 'first_name') ?>" data-field="first_name">
                    <?= form_error($errors, 'first_name') ?>
                </div>

                <div class="field">
                    <label for="middle_name">Middle Name <span class="optional">optional</span></label>
                    <input type="text" id="middle_name" name="middle_name" maxlength="<?= (int) $seed['name_max'] ?>"
                           value="<?= old_value($old, 'middle_name') ?>" data-field="middle_name">
                    <?= form_error($errors, 'middle_name') ?>
                </div>
            </div>

            <div class="grid-2">
                <div class="field">
                    <label for="family_name">Family Name <span class="req">*</span></label>
                    <input type="text" id="family_name" name="family_name" required maxlength="<?= (int) $seed['name_max'] ?>"
                           value="<?= old_value($old, 'family_name') ?>" data-field="family_name">
                    <?= form_error($errors, 'family_name') ?>
                </div>

                <div class="field">
                    <label for="name_extension">Name Extension <span class="optional">optional</span></label>
                    <select id="name_extension" name="name_extension" data-extension-select>
                        <option value="">None</option>
                        <option value="Jr."<?= (($old['name_extension'] ?? '') === 'Jr.') ? ' selected' : '' ?>>Jr.</option>
                        <option value="Sr."<?= (($old['name_extension'] ?? '') === 'Sr.') ? ' selected' : '' ?>>Sr.</option>
                        <option value="Other"<?= (($old['name_extension'] ?? '') === 'Other') ? ' selected' : '' ?>>Other</option>
                    </select>
                    <?= form_error($errors, 'name_extension') ?>
                </div>
            </div>

            <div class="field" data-extension-wrap hidden>
                <label for="extension_other">Other Name Extension <span class="optional">optional</span></label>
                <input type="text" id="extension_other" name="extension_other" maxlength="3"
                       value="<?= old_value($old, 'extension_other') ?>" data-field="extension_other">
                <?= form_error($errors, 'extension_other') ?>
                <span class="field-hint">Use I, II, III, IV, IX or X. Saved exactly as typed.</span>
            </div>

            <div class="field">
                <label for="age">Age (calculated)</label>
                <input type="text" id="age" name="age" value="<?= e($ageValue) ?>" readonly tabindex="-1">
                <span class="field-hint">Calculated by the server from your birthdate. You must be at least 18.</span>
            </div>
        </fieldset>

        <fieldset>
            <legend>Address</legend>

            <div class="field">
                <label for="purok_street">Purok / Street <span class="req">*</span></label>
                <input type="text" id="purok_street" name="purok_street" required maxlength="50"
                       value="<?= old_value($old, 'purok_street') ?>" data-field="purok_street">
                <?= form_error($errors, 'purok_street') ?>
            </div>

            <div class="grid-2">
                <div class="field">
                    <label for="barangay">Barangay <span class="req">*</span></label>
                    <input type="text" id="barangay" name="barangay" required maxlength="50"
                           value="<?= old_value($old, 'barangay') ?>" data-field="barangay">
                    <?= form_error($errors, 'barangay') ?>
                </div>

                <div class="field">
                    <label for="municipality">Municipality / City <span class="req">*</span></label>
                    <input type="text" id="municipality" name="municipality" required maxlength="50"
                           value="<?= old_value($old, 'municipality') ?>" data-field="municipality">
                    <?= form_error($errors, 'municipality') ?>
                </div>
            </div>

            <div class="grid-2">
                <div class="field">
                    <label for="province">Province <span class="req">*</span></label>
                    <input type="text" id="province" name="province" required maxlength="50"
                           value="<?= old_value($old, 'province') ?>" data-field="province">
                    <?= form_error($errors, 'province') ?>
                </div>

                <div class="field">
                    <label for="country">Country <span class="req">*</span></label>
                    <input type="text" id="country" name="country" required maxlength="50"
                           value="<?= old_value($old, 'country', 'Philippines') ?>" data-field="country">
                    <?= form_error($errors, 'country') ?>
                </div>
            </div>

            <div class="field field-narrow">
                <label for="zip_code">ZIP Code <span class="req">*</span></label>
                <input type="text" id="zip_code" name="zip_code" required maxlength="4" inputmode="numeric"
                       value="<?= old_value($old, 'zip_code') ?>" data-field="zip_code">
                <?= form_error($errors, 'zip_code') ?>
            </div>
        </fieldset>

        <fieldset>
            <legend>Account credentials</legend>

            <div class="field">
                <label for="email">Email <span class="req">*</span></label>
                <input type="email" id="email" name="email" required maxlength="100" autocomplete="email"
                       value="<?= old_value($old, 'email') ?>" data-field="email">
                <?= form_error($errors, 'email') ?>
                <span class="field-hint">Use a real inbox you can open on demo day. OTPs and alerts go here.</span>
            </div>

            <div class="field">
                <label for="username">Username <span class="req">*</span></label>
                <input type="text" id="username" name="username" required
                       minlength="<?= (int) $seed['username_min'] ?>" maxlength="<?= (int) $seed['username_max'] ?>"
                       autocomplete="username" value="<?= old_value($old, 'username') ?>"
                       data-field="username" data-check-username>
                <?= form_error($errors, 'username') ?>
                <span class="field-hint" data-username-status>
                    <?= (int) $seed['username_min'] ?>–<?= (int) $seed['username_max'] ?> letters or digits, starting with a letter.
                </span>
            </div>

            <div class="grid-2">
                <div class="field">
                    <label for="password">Password <span class="req">*</span></label>
                    <div class="input-with-button">
                        <input type="password" id="password" name="password" required
                               minlength="<?= (int) $seed['password_min'] ?>" maxlength="64"
                               autocomplete="new-password" data-field="password" data-password-main>
                        <button type="button" class="input-button" data-toggle-password="password">Show</button>
                    </div>
                    <div class="meter" aria-hidden="true"><span class="meter-bar" data-meter-bar></span></div>
                    <span class="field-hint" data-strength-label>Weak</span>
                    <?= form_error($errors, 'password') ?>
                </div>

                <div class="field">
                    <label for="confirm_password">Re-enter Password <span class="req">*</span></label>
                    <div class="input-with-button">
                        <input type="password" id="confirm_password" name="confirm_password" required maxlength="64"
                               autocomplete="new-password" data-field="confirm_password">
                        <button type="button" class="input-button" data-toggle-password="confirm_password">Show</button>
                    </div>
                    <?= form_error($errors, 'confirm_password') ?>
                </div>
            </div>
            <p class="field-hint">
                Minimum <?= (int) $seed['password_min'] ?> characters. Weak passwords cannot be submitted.
            </p>
        </fieldset>

        <fieldset>
            <legend>Security questions</legend>
            <p class="muted">These three questions are chosen by your seed. Answers are stored hashed and are not case-sensitive.</p>

            <?php foreach ($seed['questions'] as $index => $question): ?>
                <div class="field">
                    <label for="answer_<?= $index + 1 ?>">
                        <?= e($question['text']) ?> <span class="req">*</span>
                        <span class="q-tag">Q<?= (int) $question['no'] ?></span>
                    </label>
                    <input type="text" id="answer_<?= $index + 1 ?>" name="answer_<?= $index + 1 ?>" required
                           maxlength="50" autocomplete="off" data-field="answer_<?= $index + 1 ?>">
                    <?= form_error($errors, 'answer_' . ($index + 1)) ?>
                </div>
            <?php endforeach; ?>
        </fieldset>

        <fieldset>
            <legend>Health information</legend>

            <div class="grid-2">
                <div class="field">
                    <label for="philhealth_no">PhilHealth Number <span class="req">*</span></label>
                    <input type="text" id="philhealth_no" name="philhealth_no" required maxlength="14"
                           placeholder="xx-xxxxxxxxx-x" inputmode="numeric"
                           value="<?= old_value($old, 'philhealth_no') ?>" data-field="philhealth_no">
                    <?= form_error($errors, 'philhealth_no') ?>
                    <span class="field-hint">Encrypted with AES-256 in the database.</span>
                </div>

                <div class="field">
                    <label for="blood_type">Blood Type <span class="req">*</span></label>
                    <select id="blood_type" name="blood_type" required data-field="blood_type">
                        <option value="">Select blood type</option>
                        <?php foreach (['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'] as $blood): ?>
                            <option value="<?= e($blood) ?>"<?= (($old['blood_type'] ?? '') === $blood) ? ' selected' : '' ?>><?= e($blood) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <?= form_error($errors, 'blood_type') ?>
                </div>
            </div>

            <div class="grid-2">
                <div class="field">
                    <label for="emergency_contact">Emergency Contact Number <span class="req">*</span></label>
                    <input type="text" id="emergency_contact" name="emergency_contact" required maxlength="11"
                           inputmode="numeric" placeholder="09xxxxxxxxx"
                           value="<?= old_value($old, 'emergency_contact') ?>" data-field="emergency_contact">
                    <?= form_error($errors, 'emergency_contact') ?>
                </div>

                <div class="field">
                    <label for="allergies">Known Allergies <span class="optional">optional</span></label>
                    <input type="text" id="allergies" name="allergies" maxlength="100"
                           value="<?= old_value($old, 'allergies') ?>" data-field="allergies">
                    <?= form_error($errors, 'allergies') ?>
                </div>
            </div>
        </fieldset>

        <fieldset>
            <legend>Privacy consent</legend>
            <div class="checkbox-row">
                <input type="checkbox" id="consent" name="consent" value="1" required
                       <?= !empty($old['consent']) ? 'checked' : '' ?> data-field="consent">
                <label for="consent">
                    I have read the <a href="privacy.php">Privacy Notice</a> and agree to the collection and
                    processing of my personal data in accordance with the Data Privacy Act of 2012 (RA 10173).
                    <span class="req">*</span>
                </label>
            </div>
            <?= form_error($errors, 'consent') ?>
        </fieldset>

        <fieldset>
            <legend>Bot protection</legend>
            <div class="captcha-row">
                <img src="<?= e(captcha_image_src()) ?>" alt="CAPTCHA image" width="220" height="70" data-captcha-image>
                <div class="captcha-controls">
                    <button type="button" class="btn btn-small btn-outline" data-captcha-refresh>New image</button>
                    <div class="field">
                        <label for="captcha">Type the characters <span class="req">*</span></label>
                        <input type="text" id="captcha" name="captcha" required maxlength="6" autocomplete="off"
                               autocapitalize="characters" data-field="captcha">
                        <?= form_error($errors, 'captcha') ?>
                    </div>
                </div>
            </div>
        </fieldset>

        <button type="submit" class="btn btn-wide">Register</button>
        <p class="muted small">After saving, a 6-digit verification code is sent to your email.</p>
    </form>
</section>

<?php render_footer(); ?>
