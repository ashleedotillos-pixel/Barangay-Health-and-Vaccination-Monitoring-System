<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

/* --------------------------------------------------------------------------
 * Encryption at rest: AES-256-CBC with a random IV + HMAC-SHA256.
 * Format: base64( IV (16) || ciphertext || HMAC (32) )
 * -------------------------------------------------------------------------- */

function encryption_key(): string
{
    global $config;
    $key = base64_decode((string) ($config['encryption_key'] ?? ''), true);
    if ($key === false || strlen($key) !== 32) {
        throw new RuntimeException('Encryption key must be 32 bytes (base64 encoded).');
    }
    return $key;
}

function encrypt_sensitive(string $plaintext): string
{
    $key = encryption_key();
    $iv = random_bytes(16);
    $ciphertext = openssl_encrypt($plaintext, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    if ($ciphertext === false) {
        throw new RuntimeException('Encryption failed.');
    }
    $macKey = hash_hmac('sha256', 'hmac', $key, true);
    $mac = hash_hmac('sha256', $iv . $ciphertext, $macKey, true);
    return base64_encode($iv . $ciphertext . $mac);
}

function decrypt_sensitive(string $encoded): string
{
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) < 49) {
        return '';
    }
    $key = encryption_key();
    $iv = substr($raw, 0, 16);
    $mac = substr($raw, -32);
    $ciphertext = substr($raw, 16, -32);
    $macKey = hash_hmac('sha256', 'hmac', $key, true);
    $expected = hash_hmac('sha256', $iv . $ciphertext, $macKey, true);
    if (!hash_equals($expected, $mac)) {
        return '';
    }
    $plain = openssl_decrypt($ciphertext, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return $plain === false ? '' : $plain;
}

/* --------------------------------------------------------------------------
 * IP blocking (across any account, in a rolling window)
 * -------------------------------------------------------------------------- */

function ip_block_status(PDO $pdo, string $ip): array
{
    $stmt = $pdo->prepare('SELECT failures, window_start, blocked_until FROM ip_blocks WHERE ip_address = :ip LIMIT 1');
    $stmt->execute([':ip' => $ip]);
    $row = $stmt->fetch();

    if (!$row || empty($row['blocked_until'])) {
        return ['blocked' => false, 'until' => null, 'seconds' => 0, 'failures' => (int) ($row['failures'] ?? 0)];
    }

    $untilTs = strtotime((string) $row['blocked_until']);
    $seconds = $untilTs - time();
    if ($seconds <= 0) {
        return ['blocked' => false, 'until' => (string) $row['blocked_until'], 'seconds' => 0, 'failures' => (int) $row['failures']];
    }

    return ['blocked' => true, 'until' => (string) $row['blocked_until'], 'seconds' => $seconds, 'failures' => (int) $row['failures']];
}

function register_ip_failure(PDO $pdo, string $ip, array $seed): array
{
    $current = ip_block_status($pdo, $ip);
    if ($current['blocked']) {
        return $current;
    }

    $stmt = $pdo->prepare('SELECT * FROM ip_blocks WHERE ip_address = :ip LIMIT 1');
    $stmt->execute([':ip' => $ip]);
    $row = $stmt->fetch();

    $nowTs = time();
    $windowStart = $row ? strtotime((string) $row['window_start']) : false;
    $inWindow = $windowStart !== false && ($nowTs - $windowStart) <= ((int) $seed['ip_window'] * 60);

    $failures = $inWindow ? ((int) $row['failures'] + 1) : 1;
    $windowStartSql = $inWindow ? (string) $row['window_start'] : date('Y-m-d H:i:s', $nowTs);
    $blockedUntil = null;

    if ($failures >= (int) $seed['ip_threshold']) {
        // One block per threshold crossing; the block ends after 10 minutes.
        $blockedUntil = date('Y-m-d H:i:s', $nowTs + ((int) $seed['ip_block'] * 60));
        log_event($pdo, 'IP_BLOCKED', null, null, 'IP ' . $ip . ' reached ' . $failures . ' failures within ' . $seed['ip_window'] . ' minutes.');
    }

    if ($row) {
        $update = $pdo->prepare(
            'UPDATE ip_blocks
                SET failures = :failures,
                    window_start = :window_start,
                    blocked_until = :blocked_until,
                    updated_at = :updated_at
              WHERE ip_address = :ip'
        );
        $update->execute([
            ':failures'      => $failures,
            ':window_start'  => $windowStartSql,
            ':blocked_until' => $blockedUntil,
            ':updated_at'    => now(),
            ':ip'            => $ip,
        ]);
    } else {
        $insert = $pdo->prepare(
            'INSERT INTO ip_blocks (ip_address, failures, window_start, blocked_until, updated_at)
             VALUES (:ip, :failures, :window_start, :blocked_until, :updated_at)'
        );
        $insert->execute([
            ':ip'            => $ip,
            ':failures'      => $failures,
            ':window_start'  => $windowStartSql,
            ':blocked_until' => $blockedUntil,
            ':updated_at'    => now(),
        ]);
    }

    return ip_block_status($pdo, $ip);
}

/* --------------------------------------------------------------------------
 * Progressive account lockout
 * -------------------------------------------------------------------------- */

function account_lock_status(array $user): array
{
    if (empty($user['locked_until'])) {
        return ['locked' => false, 'seconds' => 0, 'until' => null];
    }
    $seconds = strtotime((string) $user['locked_until']) - time();
    if ($seconds <= 0) {
        return ['locked' => false, 'seconds' => 0, 'until' => (string) $user['locked_until']];
    }
    return ['locked' => true, 'seconds' => $seconds, 'until' => (string) $user['locked_until']];
}

/**
 * Record a failed password/security answer.
 * Returns ['tier' => 0|1|2|3, 'alert_tier' => 0|1|2|3, 'locked_seconds' => int]
 */
function register_account_failure(PDO $pdo, array $user, array $seed): array
{
    $attempts = (int) ($user['failed_attempts'] ?? 0) + 1;
    $alertTier = 0;
    $lockSeconds = 0;

    if ($attempts === 1) {
        $alertTier = 1;
        $lockSeconds = (int) $seed['lockout_tier_1'];
    } elseif ($attempts === 2) {
        $alertTier = 2;
        $lockSeconds = (int) $seed['lockout_tier_2'];
    } elseif ($attempts >= 3) {
        $alertTier = $attempts === 3 ? 3 : 0;
        $lockSeconds = (int) $seed['lockout_tier_3'];
    }

    $lockedUntil = date('Y-m-d H:i:s', time() + $lockSeconds);

    $highestTier = max((int) ($user['lockout_tier'] ?? 0), $alertTier);
    if ($attempts >= 3) {
        $highestTier = max($highestTier, 3);
    }

    $stmt = $pdo->prepare(
        'UPDATE users
            SET failed_attempts = :attempts,
                lockout_tier = :tier,
                locked_until = :locked_until,
                updated_at = :updated_at
          WHERE id_number = :id'
    );
    $stmt->execute([
        ':attempts'     => $attempts,
        ':tier'         => $highestTier,
        ':locked_until' => $lockedUntil,
        ':updated_at'   => now(),
        ':id'           => $user['id_number'],
    ]);

    return [
        'tier'           => $alertTier,
        'alert_tier'     => $alertTier,
        'locked_seconds' => $lockSeconds,
        'attempts'       => $attempts,
    ];
}

function reset_account_failures(PDO $pdo, string $userId): void
{
    $stmt = $pdo->prepare(
        'UPDATE users
            SET failed_attempts = 0, lockout_tier = 0, locked_until = NULL, updated_at = :updated_at
          WHERE id_number = :id'
    );
    $stmt->execute([':updated_at' => now(), ':id' => $userId]);
}

/* --------------------------------------------------------------------------
 * Password history (last 3)
 * -------------------------------------------------------------------------- */

function password_was_recently_used(PDO $pdo, string $userId, string $plainPassword): bool
{
    $stmt = $pdo->prepare(
        'SELECT password_hash FROM password_history
          WHERE user_id = :id
          ORDER BY id DESC
          LIMIT 3'
    );
    $stmt->execute([':id' => $userId]);

    foreach ($stmt->fetchAll() as $row) {
        if (password_verify($plainPassword, (string) $row['password_hash'])) {
            return true;
        }
    }
    return false;
}

function add_password_history(PDO $pdo, string $userId, string $hash): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO password_history (user_id, password_hash, created_at)
         VALUES (:id, :hash, :created_at)'
    );
    $stmt->execute([':id' => $userId, ':hash' => $hash, ':created_at' => now()]);

    // Keep only the three most recent hashes.
    $keep = $pdo->prepare(
        'SELECT id FROM password_history WHERE user_id = :id ORDER BY id DESC LIMIT 3'
    );
    $keep->execute([':id' => $userId]);
    $ids = array_map('intval', $keep->fetchAll(PDO::FETCH_COLUMN));

    if ($ids) {
        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $trim = $pdo->prepare(
            'DELETE FROM password_history WHERE user_id = ? AND id NOT IN (' . $placeholders . ')'
        );
        $trim->execute(array_merge([$userId], $ids));
    }
}
