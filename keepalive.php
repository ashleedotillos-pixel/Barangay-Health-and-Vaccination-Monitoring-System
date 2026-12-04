<?php
require __DIR__ . '/php/bootstrap.php';

if (!is_logged_in()) {
    json_response(['ok' => false], 401);
}

// Any authenticated request refreshes last_activity via enforce_idle_timeout().
$remaining = enforce_idle_timeout();
json_response(['ok' => true, 'remaining' => $remaining]);
