<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

function dashboard_event_types(): array
{
    return [
        'REGISTERED',
        'ACCOUNT_VERIFIED',
        'LOGIN_SUCCESS',
        'LOGIN_FAILED',
        'LOGOUT',
        'OTP_SENT',
        'OTP_FAILED',
        'LOCKOUT_TIER_1',
        'LOCKOUT_TIER_2',
        'LOCKOUT_TIER_3',
        'ALERT_EMAIL_SENT',
        'IP_BLOCKED',
        'ADMIN_VIEWED_DASHBOARD',
        'ADMIN_ACCESS_DENIED',
        'CSRF_REJECTED',
        'CAPTCHA_FAILED',
        'RESET_REQUESTED',
        'PASSWORD_RESET_VERIFIED',
        'PASSWORD_CHANGED',
    ];
}

function parse_dashboard_filters(array $input): array
{
    $filters = [
        'date_from'  => '',
        'date_to'    => '',
        'event_type' => '',
        'username'   => '',
        'ip'         => '',
    ];

    $from = trim((string) ($input['date_from'] ?? ''));
    if ($from !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $from)) {
        $test = DateTimeImmutable::createFromFormat('!Y-m-d', $from);
        if ($test && $test->format('Y-m-d') === $from) {
            $filters['date_from'] = $from;
        }
    }

    $to = trim((string) ($input['date_to'] ?? ''));
    if ($to !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $to)) {
        $test = DateTimeImmutable::createFromFormat('!Y-m-d', $to);
        if ($test && $test->format('Y-m-d') === $to) {
            $filters['date_to'] = $to;
        }
    }

    $type = trim((string) ($input['event_type'] ?? ''));
    if (in_array($type, dashboard_event_types(), true)) {
        $filters['event_type'] = $type;
    }

    $username = trim((string) ($input['username'] ?? ''));
    if ($username !== '') {
        $filters['username'] = substr($username, 0, 100);
    }

    $ip = trim((string) ($input['ip'] ?? ''));
    if ($ip !== '') {
        $filters['ip'] = substr($ip, 0, 45);
    }

    return $filters;
}

function admin_dashboard_data(PDO $pdo, array $filters): array
{
    $todayStart = date('Y-m-d 00:00:00');
    $todayEnd = date('Y-m-d 23:59:59');
    $now = now();

    /* Summary cards -------------------------------------------------------- */
    $types = ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'OTP_SENT', 'OTP_FAILED', 'ALERT_EMAIL_SENT'];
    $placeholders = implode(',', array_fill(0, count($types), '?'));
    $stmt = $pdo->prepare(
        'SELECT event_type, COUNT(*) AS total
           FROM activity_log
          WHERE created_at BETWEEN ? AND ?
            AND event_type IN (' . $placeholders . ')
          GROUP BY event_type'
    );
    $stmt->execute(array_merge([$todayStart, $todayEnd], $types));
    $counts = [];
    foreach ($stmt->fetchAll() as $row) {
        $counts[(string) $row['event_type']] = (int) $row['total'];
    }

    $lockedStmt = $pdo->prepare('SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL AND locked_until > :now');
    $lockedStmt->execute([':now' => $now]);

    $blockedStmt = $pdo->prepare('SELECT COUNT(*) FROM ip_blocks WHERE blocked_until IS NOT NULL AND blocked_until > :now');
    $blockedStmt->execute([':now' => $now]);

    $flagsStmt = $pdo->prepare('SELECT COUNT(*) FROM security_flags WHERE flag_date = :today');
    $flagsStmt->execute([':today' => date('Y-m-d')]);

    $summary = [
        'today_logins' => $counts['LOGIN_SUCCESS'] ?? 0,
        'today_failed' => $counts['LOGIN_FAILED'] ?? 0,
        'otp_sent'     => $counts['OTP_SENT'] ?? 0,
        'otp_failed'   => $counts['OTP_FAILED'] ?? 0,
        'alerts_sent'  => $counts['ALERT_EMAIL_SENT'] ?? 0,
        'locked_now'   => (int) $lockedStmt->fetchColumn(),
        'blocked_now'  => (int) $blockedStmt->fetchColumn(),
        'flags_today'  => (int) $flagsStmt->fetchColumn(),
    ];

    /* Failed log-ins, last 24 hours, per hour ------------------------------ */
    $from24 = date('Y-m-d H:00:00', time() - (23 * 3600));
    $stmt = $pdo->prepare(
        'SELECT created_at FROM activity_log
          WHERE event_type = :event AND created_at >= :from
          ORDER BY created_at ASC'
    );
    $stmt->execute([':event' => 'LOGIN_FAILED', ':from' => $from24]);

    $buckets = [];
    for ($i = 23; $i >= 0; $i--) {
        $ts = time() - ($i * 3600);
        $buckets[date('Y-m-d H', $ts)] = 0;
    }
    foreach ($stmt->fetchAll() as $row) {
        $key = date('Y-m-d H', strtotime((string) $row['created_at']));
        if (array_key_exists($key, $buckets)) {
            $buckets[$key]++;
        }
    }

    $hourlyLabels = [];
    $hourlyData = [];
    foreach ($buckets as $key => $count) {
        $hourlyLabels[] = date('g A', strtotime($key . ':00:00'));
        $hourlyData[] = $count;
    }

    /* Top 5 IPs by failed log-ins, last 24h -------------------------------- */
    $stmt = $pdo->prepare(
        'SELECT ip_address, COUNT(*) AS failures
           FROM activity_log
          WHERE event_type = :event AND created_at >= :from
          GROUP BY ip_address
          ORDER BY failures DESC
          LIMIT 5'
    );
    $stmt->execute([':event' => 'LOGIN_FAILED', ':from' => $from24]);

    $topIps = [];
    $blockStmt = $pdo->prepare('SELECT blocked_until FROM ip_blocks WHERE ip_address = :ip LIMIT 1');
    foreach ($stmt->fetchAll() as $row) {
        $blockStmt->execute([':ip' => $row['ip_address']]);
        $blockedUntil = $blockStmt->fetchColumn();
        $isBlocked = $blockedUntil && strtotime((string) $blockedUntil) > time();
        $topIps[] = [
            'ip'        => (string) $row['ip_address'],
            'failures'  => (int) $row['failures'],
            'blocked'   => (bool) $isBlocked,
            'blocked_until' => $isBlocked ? (string) $blockedUntil : null,
        ];
    }

    /* Security flags ------------------------------------------------------- */
    $flags = $pdo->query(
        'SELECT flag_date, pattern, target, severity, details, created_at
           FROM security_flags
          ORDER BY created_at DESC, id DESC
          LIMIT 20'
    )->fetchAll();

    /* Filtered activity log ------------------------------------------------ */
    $where = ['1 = 1'];
    $params = [];

    if ($filters['date_from'] !== '') {
        $where[] = 'created_at >= :date_from';
        $params[':date_from'] = $filters['date_from'] . ' 00:00:00';
    }
    if ($filters['date_to'] !== '') {
        $where[] = 'created_at <= :date_to';
        $params[':date_to'] = $filters['date_to'] . ' 23:59:59';
    }
    if ($filters['event_type'] !== '') {
        $where[] = 'event_type = :event_type';
        $params[':event_type'] = $filters['event_type'];
    }
    if ($filters['username'] !== '') {
        $where[] = 'username_typed LIKE :username';
        $params[':username'] = '%' . $filters['username'] . '%';
    }
    if ($filters['ip'] !== '') {
        $where[] = 'ip_address LIKE :ip';
        $params[':ip'] = '%' . $filters['ip'] . '%';
    }

    $stmt = $pdo->prepare(
        'SELECT id, event_type, username_typed, user_id, ip_address, user_agent, details, created_at
           FROM activity_log
          WHERE ' . implode(' AND ', $where) . '
          ORDER BY id DESC
          LIMIT 50'
    );
    $stmt->execute($params);
    $events = $stmt->fetchAll();

    return [
        'summary'        => $summary,
        'hourly_labels'  => $hourlyLabels,
        'hourly_data'    => $hourlyData,
        'top_ips'        => $topIps,
        'flags'          => $flags,
        'events'         => $events,
        'filters'        => $filters,
        'generated_at'   => format_pht(now()),
    ];
}
