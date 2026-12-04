<?php
require __DIR__ . '/php/bootstrap.php';

if (!is_post()) {
    redirect('index.php');
}

$username = current_username();
if (!csrf_verify_or_reject($pdo, $username)) {
    set_flash('error', 'Session expired. Please try again.');
    redirect('dashboard.php');
}

destroy_session();
redirect('login.php?loggedout=1');
