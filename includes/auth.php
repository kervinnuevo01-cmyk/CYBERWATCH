
<?php

require_once __DIR__ . "/session.php";
require_once __DIR__ . "/../config/database.php";

// Verify that the user has an active account
function requireLogin() {

    global $pdo;

    if (!isset($_SESSION['user_id'])) {

        header("Location: /cyberwatch/login.php");
        exit;

    }

    $stmt = $pdo->prepare("
        SELECT account_status
        FROM users
        WHERE user_id = ?
        LIMIT 1
    ");

    $stmt->execute([$_SESSION['user_id']]);

    $user = $stmt->fetch();

    if (!$user || $user['account_status'] !== 'Active') {

        $_SESSION = [];

        session_destroy();

        header("Location: /cyberwatch/login.php");
        exit;

    }

}

// Get logged-in user ID
function currentUserId() {

    return $_SESSION['user_id'] ?? null;

}

// Get logged-in user's role
function currentUserRole() {

    return $_SESSION['role'] ?? null;

}

?>
