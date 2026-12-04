<?php
define('SEC1_API', true);
require __DIR__ . '/bootstrap.php';

if (!is_logged_in() || !is_admin()) {
    json_response(['error' => 'unauthorized'], 401);
}

// Read-only polling must not keep an idle session alive.
$idleLimit = 10; // Instructor override: auto-logout after 10 seconds idle
$lastActivity = (int) ($_SESSION['last_activity'] ?? 0);
if ($lastActivity === 0 || (time() - $lastActivity) > $idleLimit) {
    destroy_session();
    json_response(['error' => 'session_expired'], 401);
}

require_once __DIR__ . '/admin_data.php';

$filters = parse_dashboard_filters($_GET);
$data = admin_dashboard_data($pdo, $filters);

$data['events'] = array_map(static function (array $event): array {
    return [
        'id'             => (int) $event['id'],
        'event_type'     => (string) $event['event_type'],
        'username_typed' => $event['username_typed'] !== null ? (string) $event['username_typed'] : '',
        'user_id'        => $event['user_id'] !== null ? (string) $event['user_id'] : '',
        'ip_address'     => (string) $event['ip_address'],
        'user_agent'     => (string) $event['user_agent'],
        'details'        => (string) ($event['details'] ?? ''),
        'created_at'     => (string) $event['created_at'],
        'created_pht'    => format_pht((string) $event['created_at']),
    ];
}, $data['events']);

$data['flags'] = array_map(static function (array $flag): array {
    return [
        'flag_date'  => (string) $flag['flag_date'],
        'pattern'    => (string) $flag['pattern'],
        'target'     => (string) $flag['target'],
        'severity'   => (string) $flag['severity'],
        'details'    => (string) ($flag['details'] ?? ''),
        'created_at' => (string) $flag['created_at'],
        'created_pht'=> format_pht((string) $flag['created_at']),
    ];
}, $data['flags']);

json_response($data);
