<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

function text_length(string $value): int
{
    return function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);
}

function validate_person_name(string $value, string $label, bool $required, int $max): ?string
{
    $value = trim($value);

    if ($value === '') {
        return $required ? $label . ' is required.' : null;
    }

    $length = text_length($value);
    if ($length < 2 || $length > $max) {
        return $label . ' must be 2 to ' . $max . ' characters.';
    }
    if (preg_match('/[0-9]/', $value)) {
        return 'Numbers are not allowed in ' . $label . '.';
    }
    if (preg_match('/[^A-Za-z ]/', $value)) {
        return 'Special characters are not allowed in ' . $label . '.';
    }
    if (strpos($value, '  ') !== false) {
        return 'Double space is not allowed.';
    }
    if (preg_match('/[A-Za-z]/', $value) && strtoupper($value) === $value) {
        return 'Do not use all capital letters.';
    }
    if (preg_match('/([A-Za-z])\1{2}/i', $value)) {
        return 'Three consecutive identical letters are not allowed.';
    }
    if (!preg_match('/^[A-Z][a-z]*(?: [A-Z][a-z]*)*$/', $value)) {
        return 'First letter of each word in ' . $label . ' must be capital.';
    }

    return null;
}

function validate_title_address(string $value, string $label, int $min = 2, int $max = 50): ?string
{
    $value = trim($value);
    if ($value === '') {
        return $label . ' is required.';
    }
    $length = text_length($value);
    if ($length < $min || $length > $max) {
        return $label . ' must be ' . $min . ' to ' . $max . ' characters.';
    }
    if (preg_match('/[^A-Za-z ]/', $value)) {
        return $label . ' may contain letters and spaces only.';
    }
    if (strpos($value, '  ') !== false) {
        return 'Double space is not allowed in ' . $label . '.';
    }
    if (preg_match('/[A-Za-z]/', $value) && strtoupper($value) === $value) {
        return 'Do not use all capital letters in ' . $label . '.';
    }
    if (!preg_match('/^[A-Z][a-z]*(?: [A-Z][a-z]*)*$/', $value)) {
        return 'First letter of each word in ' . $label . ' must be capital.';
    }
    return null;
}

/**
 * Validate registration fields.
 * Returns [$clean, $errors] where $errors is keyed by field name.
 */
function validate_registration(PDO $pdo, array $in, array $seed): array
{
    $clean = [];
    $errors = [];

    /* ID Number ------------------------------------------------------------ */
    $idNumber = trim((string) ($in['id_number'] ?? ''));
    $clean['id_number'] = $idNumber;
    if ($idNumber === '') {
        $errors['id_number'] = 'ID Number is required.';
    } elseif (!preg_match('/^\d{4}-\d{4}$/', $idNumber)) {
        $errors['id_number'] = 'ID Number must follow the format xxxx-xxxx.';
    } else {
        $check = $pdo->prepare('SELECT 1 FROM users WHERE id_number = :id LIMIT 1');
        $check->execute([':id' => $idNumber]);
        if ($check->fetchColumn()) {
            $errors['id_number'] = 'This ID Number is already registered.';
        }
    }

    /* Names ---------------------------------------------------------------- */
    $clean['first_name'] = trim((string) ($in['first_name'] ?? ''));
    $clean['middle_name'] = trim((string) ($in['middle_name'] ?? ''));
    $clean['family_name'] = trim((string) ($in['family_name'] ?? ''));

    $nameError = validate_person_name($clean['first_name'], 'First Name', true, (int) $seed['name_max']);
    if ($nameError) {
        $errors['first_name'] = $nameError;
    }
    $nameError = validate_person_name($clean['middle_name'], 'Middle Name', false, (int) $seed['name_max']);
    if ($nameError) {
        $errors['middle_name'] = $nameError;
    }
    $nameError = validate_person_name($clean['family_name'], 'Family Name', true, (int) $seed['name_max']);
    if ($nameError) {
        $errors['family_name'] = $nameError;
    }

    /* Name Extension ------------------------------------------------------- */
    $extensionChoice = trim((string) ($in['name_extension'] ?? ''));
    $extensionOther = trim((string) ($in['extension_other'] ?? ''));
    $clean['name_extension'] = '';

    if ($extensionChoice === '') {
        $clean['name_extension'] = '';
    } elseif (in_array($extensionChoice, ['Jr.', 'Sr.'], true)) {
        $clean['name_extension'] = $extensionChoice;
    } elseif ($extensionChoice === 'Other') {
        if ($extensionOther === '') {
            $errors['extension_other'] = 'Please type the Name Extension (I, II, III, IV, IX or X).';
        } elseif (!in_array(strtoupper($extensionOther), ['I', 'II', 'III', 'IV', 'IX', 'X'], true)) {
            $errors['extension_other'] = 'Name Extension must be I, II, III, IV, IX or X.';
        } else {
            // Save exactly what the user typed.
            $clean['name_extension'] = $extensionOther;
        }
    } else {
        $errors['name_extension'] = 'Please select a valid Name Extension.';
    }

    /* Birthdate and Age ---------------------------------------------------- */
    $birthdate = trim((string) ($in['birthdate'] ?? ''));
    $clean['birthdate'] = $birthdate;
    $clean['age'] = 0;

    if ($birthdate === '') {
        $errors['birthdate'] = 'Birthdate is required.';
    } else {
        $date = DateTimeImmutable::createFromFormat('!Y-m-d', $birthdate);
        if (!$date || $date->format('Y-m-d') !== $birthdate) {
            $errors['birthdate'] = 'Please enter a valid birthdate.';
        } elseif ($date > new DateTimeImmutable('today')) {
            $errors['birthdate'] = 'Birthdate cannot be in the future.';
        } else {
            $age = (new DateTimeImmutable('today'))->diff($date)->y;
            $clean['age'] = $age;
            if ($age < 18) {
                $errors['birthdate'] = 'You must be at least 18 years old to register.';
            }
        }
    }

    /* Address -------------------------------------------------------------- */
    $clean['purok_street'] = trim((string) ($in['purok_street'] ?? ''));
    $clean['barangay'] = trim((string) ($in['barangay'] ?? ''));
    $clean['municipality'] = trim((string) ($in['municipality'] ?? ''));
    $clean['province'] = trim((string) ($in['province'] ?? ''));
    $clean['country'] = trim((string) ($in['country'] ?? ''));
    $clean['zip_code'] = trim((string) ($in['zip_code'] ?? ''));

    if ($clean['purok_street'] === '') {
        $errors['purok_street'] = 'Purok/Street is required.';
    } else {
        $len = text_length($clean['purok_street']);
        if ($len < 3 || $len > 50) {
            $errors['purok_street'] = 'Purok/Street must be 3 to 50 characters.';
        } elseif (preg_match('/[^A-Za-z0-9 ]/', $clean['purok_street'])) {
            $errors['purok_street'] = 'Purok/Street may contain letters, digits and spaces only.';
        } elseif (strpos($clean['purok_street'], '  ') !== false) {
            $errors['purok_street'] = 'Double space is not allowed in Purok/Street.';
        }
    }

    foreach (['barangay' => 'Barangay', 'municipality' => 'Municipality/City', 'province' => 'Province', 'country' => 'Country'] as $key => $label) {
        $error = validate_title_address($clean[$key], $label);
        if ($error) {
            $errors[$key] = $error;
        }
    }

    if ($clean['zip_code'] === '') {
        $errors['zip_code'] = 'ZIP Code is required.';
    } elseif (!preg_match('/^\d{4}$/', $clean['zip_code'])) {
        $errors['zip_code'] = 'ZIP Code must be exactly 4 digits.';
    }

    /* Email ---------------------------------------------------------------- */
    $email = strtolower(trim((string) ($in['email'] ?? '')));
    $clean['email'] = $email;
    if ($email === '') {
        $errors['email'] = 'Email is required.';
    } elseif (strlen($email) > 100) {
        $errors['email'] = 'Email must be at most 100 characters.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Please enter a valid email address.';
    } else {
        $check = $pdo->prepare('SELECT 1 FROM users WHERE email = :email LIMIT 1');
        $check->execute([':email' => $email]);
        if ($check->fetchColumn()) {
            $errors['email'] = 'This email is already registered.';
        }
    }

    /* Username ------------------------------------------------------------- */
    $username = trim((string) ($in['username'] ?? ''));
    $clean['username'] = $username;
    if ($username === '') {
        $errors['username'] = 'Username is required.';
    } elseif (!preg_match('/^[A-Za-z]/', $username)) {
        $errors['username'] = 'Username must start with a letter.';
    } elseif (!preg_match('/^[A-Za-z0-9]+$/', $username)) {
        $errors['username'] = 'Username may contain letters and digits only.';
    } elseif (text_length($username) < (int) $seed['username_min']) {
        $errors['username'] = 'Username must be at least ' . $seed['username_min'] . ' characters.';
    } elseif (text_length($username) > (int) $seed['username_max']) {
        $errors['username'] = 'Username must be at most ' . $seed['username_max'] . ' characters.';
    } else {
        $check = $pdo->prepare('SELECT 1 FROM users WHERE username = :username LIMIT 1');
        $check->execute([':username' => $username]);
        if ($check->fetchColumn()) {
            $errors['username'] = 'This username is already taken.';
        }
    }

    /* Password ------------------------------------------------------------- */
    $password = (string) ($in['password'] ?? '');
    $confirm = (string) ($in['confirm_password'] ?? '');
    $minPassword = (int) $seed['password_min'];

    if ($password === '') {
        $errors['password'] = 'Password is required.';
    } elseif (strlen($password) < $minPassword) {
        $errors['password'] = 'Password must be at least ' . $minPassword . ' characters.';
    } elseif (strlen($password) > 64) {
        $errors['password'] = 'Password must be at most 64 characters.';
    } elseif (password_strength($password, $minPassword)['label'] === 'Weak') {
        $errors['password'] = 'Password is too weak. Use upper case, lower case, a number and a symbol.';
    }

    if ($confirm === '') {
        $errors['confirm_password'] = 'Please re-enter your password.';
    } elseif ($password !== $confirm) {
        $errors['confirm_password'] = 'Passwords do not match.';
    }

    /* System fields -------------------------------------------------------- */
    $philhealth = trim((string) ($in['philhealth_no'] ?? ''));
    $clean['philhealth_no'] = $philhealth;
    if ($philhealth === '') {
        $errors['philhealth_no'] = 'PhilHealth Number is required.';
    } elseif (!preg_match('/^\d{2}-\d{9}-\d$/', $philhealth)) {
        $errors['philhealth_no'] = 'PhilHealth Number must follow the format xx-xxxxxxxxx-x.';
    }

    $bloodType = trim((string) ($in['blood_type'] ?? ''));
    $clean['blood_type'] = $bloodType;
    $allowedBlood = ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'];
    if ($bloodType === '') {
        $errors['blood_type'] = 'Please select a blood type.';
    } elseif (!in_array($bloodType, $allowedBlood, true)) {
        $errors['blood_type'] = 'Please select a valid blood type.';
    }

    $emergency = trim((string) ($in['emergency_contact'] ?? ''));
    $clean['emergency_contact'] = $emergency;
    if ($emergency === '') {
        $errors['emergency_contact'] = 'Emergency Contact Number is required.';
    } elseif (!preg_match('/^09\d{9}$/', $emergency)) {
        $errors['emergency_contact'] = 'Contact number must be 11 digits and start with 09.';
    }

    $allergies = trim((string) ($in['allergies'] ?? ''));
    $clean['allergies'] = $allergies === '' ? null : $allergies;
    if ($allergies !== '') {
        if (text_length($allergies) > 100) {
            $errors['allergies'] = 'Allergies must be at most 100 characters.';
        } elseif (!preg_match('/^[A-Za-z, ]+$/', $allergies)) {
            $errors['allergies'] = 'Allergies may contain letters, commas and spaces only.';
        }
    }

    /* Security answers ----------------------------------------------------- */
    for ($i = 0; $i < 3; $i++) {
        $key = 'answer_' . ($i + 1);
        $answer = trim((string) ($in[$key] ?? ''));
        $clean[$key] = $answer;
        $label = 'Answer to Question ' . ($i + 1);

        if ($answer === '') {
            $errors[$key] = $label . ' is required.';
        } elseif (text_length($answer) < 2 || text_length($answer) > 50) {
            $errors[$key] = $label . ' must be 2 to 50 characters.';
        } elseif (!preg_match('/^[A-Za-z ]+$/', $answer)) {
            $errors[$key] = $label . ' may contain letters and spaces only.';
        } elseif (strpos($answer, '  ') !== false) {
            $errors[$key] = 'Double space is not allowed.';
        }
    }

    /* Privacy consent ------------------------------------------------------ */
    $clean['consent'] = isset($in['consent']);
    if (!$clean['consent']) {
        $errors['consent'] = 'You must agree to the Privacy Notice to register.';
    }

    return [$clean, $errors];
}
