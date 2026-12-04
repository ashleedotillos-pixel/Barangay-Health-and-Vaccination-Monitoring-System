<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

/**
 * Append one event to the activity log.
 * The application never updates or deletes rows in this table.
 */
function log_event(PDO $pdo, string $eventType, ?string $usernameTyped = null, ?string $userId = null, string $details = ''): void
{
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO activity_log
                (event_type, username_typed, user_id, ip_address, user_agent, details, created_at)
             VALUES
                (:event_type, :username_typed, :user_id, :ip, :ua, :details, :created_at)'
        );

        $usernameTyped = $usernameTyped !== null && $usernameTyped !== ''
            ? substr($usernameTyped, 0, 100)
            : null;

        $stmt->execute([
            ':event_type'     => substr($eventType, 0, 40),
            ':username_typed' => $usernameTyped,
            ':user_id'        => $userId,
            ':ip'             => client_ip(),
            ':ua'             => client_agent(),
            ':details'        => $details,
            ':created_at'     => now(),
        ]);
    } catch (Throwable $e) {
        error_log('Activity log insert failed: ' . $e->getMessage());
    }
}
