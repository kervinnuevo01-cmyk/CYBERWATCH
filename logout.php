<?php

require_once __DIR__ . "/includes/session.php";
require_once __DIR__ . "/includes/csrf.php";
require_once __DIR__ . "/includes/audit.php";

// Only allow POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    http_response_code(405);
    exit("Method not allowed.");

}

// Verify CSRF token
if (!verifyCSRFToken($_POST['csrf_token'] ?? null)) {

    logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token submitted on logout.");
    http_response_code(403);
    exit("Invalid security token.");

}

if (isset($_SESSION['user_id'])) {
    logAudit("LOGOUT", "User logged out.");
}

// Clear session data
session_unset();
$_SESSION = [];

// Expire the session cookie
if (ini_get("session.use_cookies")) {

    $params = session_get_cookie_params();

    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params['path'],
        $params['domain'],
        $params['secure'],
        $params['httponly']
    );

}

// Destroy session
session_destroy();

// Return to login page
header("Location: login.php");
exit;
