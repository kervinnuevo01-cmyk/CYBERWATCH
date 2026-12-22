
<?php

// Prevent PHP session attacks
ini_set('session.use_only_cookies', '1');
ini_set('session.use_strict_mode', '1');

// Session cookie security settings
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => false, // Local XAMPP uses HTTP
    'httponly' => true,
    'samesite' => 'Strict'
]);

// Start session
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Check session inactivity
$timeout = 1800; // 30 minutes

if (isset($_SESSION['last_activity'])) {

    if (time() - $_SESSION['last_activity'] > $timeout) {
        $_SESSION = [];

        session_destroy();

        header("Location: /cyberwatch/login.php?expired=1");
        exit;
    }
}

// Update last activity
$_SESSION['last_activity'] = time();

?>
