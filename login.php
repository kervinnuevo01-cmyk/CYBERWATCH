<?php

require_once __DIR__ . "/config/database.php";
require_once __DIR__ . "/includes/session.php";
require_once __DIR__ . "/includes/csrf.php";
require_once __DIR__ . "/includes/audit.php";
require_once __DIR__ . "/includes/mailer.php";

// Redirect if already logged in
if (isset($_SESSION['user_id'])) {
    header("Location: dashboard.php");
    exit;
}

$error = "";

// Process login form (Step 1: Verify Credentials -> Issue Email OTP)
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST['csrf_token'] ?? null)) {

        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token submitted on login page.");
        $error = "Invalid security token. Please refresh the page and try again.";

    } else {

        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';
        $ipAddress = $_SERVER['REMOTE_ADDR'] ?? null;

        if ($username === '' || $password === '') {

            $error = "Please enter your username and password.";

        } else {

            // Check recent failed login attempts
            $limit = $pdo->prepare("
                SELECT COUNT(*)
                FROM login_attempts
                WHERE username = ?
                AND ip_address <=> ?
                AND attempt_status = 'Failed'
                AND attempted_at >= DATE_SUB(NOW(), INTERVAL 1 MINUTE)
            ");

            $limit->execute([$username, $ipAddress]);
            $failedAttempts = (int) $limit->fetchColumn();

            if ($failedAttempts >= 10) {

                logAudit(
                    "LOGIN_BLOCKED",
                    "Account login temporarily blocked due to excessive failed attempts for username: " . $username
                );

                $error = "Too many failed attempts. Please try again in 1 minute.";

            } else {

                // Find user account
                $stmt = $pdo->prepare("
                    SELECT
                        users.user_id,
                        users.full_name,
                        users.username,
                        users.email,
                        users.password,
                        users.department_id,
                        users.account_status,
                        roles.role_name
                    FROM users
                    INNER JOIN roles
                        ON users.role_id = roles.role_id
                    WHERE users.username = ?
                    LIMIT 1
                ");

                $stmt->execute([$username]);
                $user = $stmt->fetch();

                // Verify account and password
                if (
                    $user &&
                    $user['account_status'] === 'Active' &&
                    password_verify($password, $user['password'])
                ) {

                    if (empty($user['email']) || !filter_var($user['email'], FILTER_VALIDATE_EMAIL)) {
                        $error = "No valid email address is registered for this account. Contact your System Administrator.";
                    } else {

                        try {
                            $otpResult = issueLoginOtp($pdo, $user);

                            if (!$otpResult['mail']['sent'] && $otpResult['mail']['mode'] === 'error') {
                                $error = "Unable to send OTP verification email: " . $otpResult['mail']['error'];
                            } else {
                                session_regenerate_id(true);

                                $_SESSION['pending_otp'] = [
                                    'user_id' => (int) $user['user_id'],
                                    'username' => $user['username'],
                                    'full_name' => $user['full_name'],
                                    'email' => $user['email'],
                                    'issued_at' => time(),
                                    'delivery_mode' => $otpResult['mail']['mode']
                                ];

                                if ($otpResult['mail']['mode'] === 'local_fallback') {
                                    $_SESSION['otp_dev_code'] = $otpResult['otp'];
                                    $_SESSION['otp_dev_reason'] = $otpResult['mail']['error'];
                                } else {
                                    unset($_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
                                }

                                $_SESSION['last_activity'] = time();
                                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                                logAudit(
                                    "OTP_SENT",
                                    "Issued login OTP (" . $otpResult['mail']['mode'] . ") to " . cwMaskEmail($user['email']),
                                    (int) $user['user_id']
                                );

                                header("Location: verify-otp.php");
                                exit;
                            }
                        } catch (Throwable $e) {
                            error_log("OTP generation error: " . $e->getMessage());
                            $error = "Unable to generate verification code. Please try again.";
                        }
                    }

                } else {

                    // Record failed login
                    $log = $pdo->prepare("
                        INSERT INTO login_attempts
                        (user_id, username, ip_address, attempt_status)
                        VALUES (?, ?, ?, 'Failed')
                    ");

                    $log->execute([
                        $user['user_id'] ?? null,
                        $username,
                        $ipAddress
                    ]);

                    $reason = ($user && $user['account_status'] !== 'Active')
                        ? "Inactive account login attempt for username: " . $username
                        : "Failed login attempt for username: " . $username;

                    logAudit("LOGIN_FAILED", $reason, $user['user_id'] ?? null);

                    $error = "Invalid username or password.";
                }
            }
        }
    }
}

$csrfToken = generateCSRFToken();

?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login | CYBERWATCH</title>
    <link rel="stylesheet" href="assets/css/auth.css?v=7">
</head>

<body>

    <div class="login-container">

        <div class="logo">
            <div class="shield">CW</div>
            <h1>CYBERWATCH</h1>
            <p>
                Cybersecurity Incident Reporting
                and Threat Monitoring
            </p>
        </div>

        <form method="POST" action="login.php" data-validate="login" novalidate>

            <h2>Welcome Back</h2>

            <p class="subtitle">
                Sign in to receive your email OTP verification code.
            </p>

            <?php if (isset($_GET['expired'])): ?>
                <div class="message">
                    Your session expired. Please log in again.
                </div>
            <?php endif; ?>

            <?php if ($error !== ''): ?>
                <div class="error js-server-error">
                    <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
                </div>
            <?php endif; ?>

            <div class="error js-form-error" style="display:none;"></div>

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>"
            >

            <label for="username">Username</label>
            <input
                type="text"
                id="username"
                name="username"
                placeholder="Enter your username"
                maxlength="50"
                autocomplete="username"
                required
            >

            <label for="password">Password</label>
            <input
                type="password"
                id="password"
                name="password"
                placeholder="Enter your password"
                autocomplete="current-password"
                required
            >

            <button type="submit">
                CONTINUE WITH OTP
            </button>

        </form>

    </div>

    <script src="assets/js/validation.js?v=4"></script>

</body>

</html>
