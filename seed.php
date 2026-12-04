<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

/**
 * Question bank from the IT 107 handout, section 5.
 */
function auth_question_bank(): array
{
    return [
        1 => 'What was the name of your first pet?',
        2 => 'Who was your best friend in elementary school?',
        3 => 'Who was your favorite teacher in high school?',
        4 => "What is your mother's maiden first name?",
        5 => 'What street did you live on in Grade 1?',
        6 => 'What was the first song you learned by heart?',
        7 => 'What was the name of your elementary school?',
        8 => 'What dish did you cook for the first time?',
    ];
}

/**
 * Derive every seeded parameter from the last two digits of the student number.
 */
function seed_params(array $config): array
{
    $digits = preg_replace('/\D/', '', (string) ($config['student_no'] ?? ''));
    if ($digits === '') {
        $digits = '00';
    }

    $d2 = (int) substr($digits, -1);
    $d1 = strlen($digits) >= 2 ? (int) substr($digits, -2, 1) : 0;

    $bank = auth_question_bank();
    $qa = ($d2 % 8) + 1;
    $qb = (($d2 + 3) % 8) + 1;
    $qc = (($d2 + 5) % 8) + 1;

    return [
        'student_no'      => (string) ($config['student_no'] ?? ''),
        'd1'              => $d1,
        'd2'              => $d2,

        'username_min'    => 6 + ($d1 % 3),
        'username_max'    => 16 + ($d2 % 5),
        'password_min'    => 8 + ($d2 % 4),
        'name_max'        => 20 + $d2,

        'forgot_after'    => 2 + ($d1 % 2),

        'lockout_tier_1'  => 15 + $d1,
        'lockout_tier_2'  => 30 + (2 * $d1),
        'lockout_tier_3'  => 60 + (4 * $d1),

        'otp_expiry'      => 3 + ($d2 % 3),
        'idle_timeout'    => 5 + ($d1 % 5),

        'ip_threshold'    => 8 + $d2,
        'ip_window'       => 10,
        'ip_block'        => 10,

        'questions'       => [
            ['no' => $qa, 'text' => $bank[$qa]],
            ['no' => $qb, 'text' => $bank[$qb]],
            ['no' => $qc, 'text' => $bank[$qc]],
        ],
    ];
}

/**
 * Human-readable seed table (used by the Design Decisions / documentation).
 */
function seed_table(array $seed): array
{
    return [
        'Min username length' => (string) $seed['username_min'],
        'Max username length' => (string) $seed['username_max'],
        'Min password length' => (string) $seed['password_min'],
        'Max name field length' => (string) $seed['name_max'],
        'Failures before Forgot Password link' => (string) $seed['forgot_after'],
        'Lockout tier 1 (seconds)' => (string) $seed['lockout_tier_1'],
        'Lockout tier 2 (seconds)' => (string) $seed['lockout_tier_2'],
        'Lockout tier 3 (seconds)' => (string) $seed['lockout_tier_3'],
        'OTP expiry (minutes)' => (string) $seed['otp_expiry'],
        'Idle session timeout (minutes)' => (string) $seed['idle_timeout'],
        'IP block threshold (failures / 10 min)' => (string) $seed['ip_threshold'],
        'Auth question A' => 'Q' . $seed['questions'][0]['no'] . ' - ' . $seed['questions'][0]['text'],
        'Auth question B' => 'Q' . $seed['questions'][1]['no'] . ' - ' . $seed['questions'][1]['text'],
        'Auth question C' => 'Q' . $seed['questions'][2]['no'] . ' - ' . $seed['questions'][2]['text'],
    ];
}
