<?php

require_once __DIR__ . "/config/database.php";
require_once __DIR__ . "/includes/session.php";
require_once __DIR__ . "/includes/csrf.php";
require_once __DIR__ . "/includes/audit.php";
require_once __DIR__ . "/includes/mailer.php";

if (isset($_SESSION['user_id'])) {
    header("Location: dashboard.php");
    exit;
}

if (empty($_SESSION['pending_otp']) || empty($_SESSION['pending_otp']['user_id'])) {
    header("Location: login.php");
    exit;
}

$pending = $_SESSION['pending_otp'];
$userId = (int) $pending['user_id'];
$maskedEmail = cwMaskEmail((string) $pending['email']);
$ipAddress = $_SERVER['REMOTE_ADDR'] ?? null;

$error = "";
$success = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST['csrf_token'] ?? null)) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token on verify-otp.php.", $userId);
        $error = "Invalid security token. Please refresh the page and try again.";
    } else {

        $action = $_POST['action'] ?? 'verify';

        if ($action === 'cancel') {
            unset($_SESSION['pending_otp'], $_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
            header("Location: login.php");
            exit;
        }

        if ($action === 'resend') {
            $elapsed = time() - (int)($pending['issued_at'] ?? 0);
            if ($elapsed < 30) {
                $wait = 30 - $elapsed;
                $error = "Please wait {$wait} seconds before requesting a new OTP.";
            } else {
                $stmt = $pdo->prepare("
                    SELECT user_id, full_name, username, email, account_status
                    FROM users
                    WHERE user_id = ?
                    LIMIT 1
                ");
                $stmt->execute([$userId]);
                $user = $stmt->fetch();

                if (!$user || $user['account_status'] !== 'Active') {
                    unset($_SESSION['pending_otp'], $_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
                    header("Location: login.php");
                    exit;
                }

                $otpResult = issueLoginOtp($pdo, $user);

                if (!$otpResult['mail']['sent'] && $otpResult['mail']['mode'] === 'error') {
                    $error = "Failed to resend OTP: " . $otpResult['mail']['error'];
                } else {
                    $_SESSION['pending_otp']['issued_at'] = time();
                    $_SESSION['pending_otp']['delivery_mode'] = $otpResult['mail']['mode'];

                    if ($otpResult['mail']['mode'] === 'local_fallback') {
                        $_SESSION['otp_dev_code'] = $otpResult['otp'];
                        $_SESSION['otp_dev_reason'] = $otpResult['mail']['error'];
                    } else {
                        unset($_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
                    }

                    logAudit("OTP_RESENT", "Resent login OTP (" . $otpResult['mail']['mode'] . ") to " . $maskedEmail, $userId);
                    $success = "A new 6-digit verification code has been issued.";
                }
            }
        } elseif ($action === 'verify') {

            $enteredOtp = preg_replace('/\s+/', '', trim($_POST['otp_code'] ?? ''));

            if (!preg_match('/^\d{6}$/', $enteredOtp)) {
                $error = "Please enter a valid 6-digit OTP code.";
            } else {

                $otpStmt = $pdo->prepare("
                    SELECT otp_id, otp_hash, attempts, expires_at
                    FROM login_otps
                    WHERE user_id = ?
                      AND used = 0
                    ORDER BY otp_id DESC
                    LIMIT 1
                ");
                $otpStmt->execute([$userId]);
                $otpRow = $otpStmt->fetch();

                if (!$otpRow) {
                    $error = "No active verification code found. Please click Resend OTP or sign in again.";
                } elseif (strtotime($otpRow['expires_at']) < time()) {
                    $pdo->prepare("UPDATE login_otps SET used = 1 WHERE otp_id = ?")->execute([$otpRow['otp_id']]);
                    $error = "This verification code has expired. Please request a new OTP.";
                } elseif ((int)$otpRow['attempts'] >= 5) {
                    $pdo->prepare("UPDATE login_otps SET used = 1 WHERE otp_id = ?")->execute([$otpRow['otp_id']]);
                    unset($_SESSION['pending_otp'], $_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
                    logAudit("OTP_LOCKED", "Exceeded maximum OTP verification attempts.", $userId);
                    $error = "Too many incorrect OTP attempts. Please sign in again.";
                } elseif (!password_verify($enteredOtp, $otpRow['otp_hash'])) {

                    $newAttempts = (int)$otpRow['attempts'] + 1;
                    $pdo->prepare("UPDATE login_otps SET attempts = ? WHERE otp_id = ?")->execute([$newAttempts, $otpRow['otp_id']]);

                    logAudit("OTP_FAILED", "Invalid OTP entered (attempt {$newAttempts}/5).", $userId);

                    if ($newAttempts >= 5) {
                        $pdo->prepare("UPDATE login_otps SET used = 1 WHERE otp_id = ?")->execute([$otpRow['otp_id']]);
                        unset($_SESSION['pending_otp'], $_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
                        $error = "Maximum OTP attempts reached. Please return to login and try again.";
                    } else {
                        $remaining = 5 - $newAttempts;
                        $error = "Invalid verification code. {$remaining} attempt(s) remaining.";
                    }

                } else {

                    // Valid OTP -> Complete Login
                    $userStmt = $pdo->prepare("
                        SELECT
                            users.user_id,
                            users.full_name,
                            users.username,
                            users.email,
                            users.department_id,
                            users.account_status,
                            roles.role_name
                        FROM users
                        INNER JOIN roles ON users.role_id = roles.role_id
                        WHERE users.user_id = ?
                        LIMIT 1
                    ");
                    $userStmt->execute([$userId]);
                    $user = $userStmt->fetch();

                    if (!$user || $user['account_status'] !== 'Active') {
                        unset($_SESSION['pending_otp'], $_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);
                        $error = "This account is no longer active.";
                    } else {
                        $pdo->prepare("UPDATE login_otps SET used = 1 WHERE otp_id = ?")->execute([$otpRow['otp_id']]);

                        $log = $pdo->prepare("
                            INSERT INTO login_attempts
                            (user_id, username, ip_address, attempt_status)
                            VALUES (?, ?, ?, 'Success')
                        ");
                        $log->execute([
                            $user['user_id'],
                            $user['username'],
                            $ipAddress
                        ]);

                        session_regenerate_id(true);

                        unset($_SESSION['pending_otp'], $_SESSION['otp_dev_code'], $_SESSION['otp_dev_reason']);

                        $_SESSION['user_id'] = $user['user_id'];
                        $_SESSION['full_name'] = $user['full_name'];
                        $_SESSION['username'] = $user['username'];
                        $_SESSION['role'] = $user['role_name'];
                        $_SESSION['department_id'] = $user['department_id'];
                        $_SESSION['last_activity'] = time();

                        logAudit("LOGIN", "User successfully logged in after email OTP verification.");

                        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                        header("Location: dashboard.php");
                        exit;
                    }
                }
            }
        }
    }
}

$csrfToken = generateCSRFToken();
$devOtp = $_SESSION['otp_dev_code'] ?? null;
$devReason = $_SESSION['otp_dev_reason'] ?? '';
$deliveryMode = $_SESSION['pending_otp']['delivery_mode'] ?? 'smtp';
?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OTP Verification | CYBERWATCH</title>
    <link rel="stylesheet" href="assets/css/auth.css?v=7">
</head>

<body>

    <div class="login-container">

        <div class="logo">
            <div class="shield">CW</div>
            <h1>CYBERWATCH</h1>
            <p>Two-Step Email OTP Verification</p>
        </div>

        <h2>Enter Verification Code</h2>
        <p class="subtitle">
            <?php if ($deliveryMode === 'smtp'): ?>
                We sent a 6-digit OTP to <strong><?= htmlspecialchars($maskedEmail, ENT_QUOTES, 'UTF-8') ?></strong>. It expires in 5 minutes.
            <?php else: ?>
                Registered email: <strong><?= htmlspecialchars($maskedEmail, ENT_QUOTES, 'UTF-8') ?></strong> (expires in 5 minutes).
            <?php endif; ?>
        </p>

        <?php if ($devOtp !== null): ?>
            <div class="message">
                <strong>Local XAMPP Fallback Mode:</strong>
                <?= htmlspecialchars($devReason, ENT_QUOTES, 'UTF-8') ?><br>
                Test OTP Code: <strong style="font-size:18px;letter-spacing:3px;"><?= htmlspecialchars($devOtp, ENT_QUOTES, 'UTF-8') ?></strong>
            </div>
        <?php endif; ?>

        <?php if ($success !== ''): ?>
            <div class="success">
                <?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?>
            </div>
        <?php endif; ?>

        <?php if ($error !== ''): ?>
            <div class="error js-server-error">
                <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
            </div>
        <?php endif; ?>

        <form method="POST" action="verify-otp.php" data-validate="verify-otp" novalidate>
            <div class="error js-form-error" style="display:none;"></div>
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
            <input type="hidden" name="action" value="verify">

            <label for="otp_code">6-Digit OTP Code</label>
            <input
                type="text"
                id="otp_code"
                name="otp_code"
                inputmode="numeric"
                maxlength="6"
                placeholder="Enter 6-digit code"
                autocomplete="one-time-code"
                required
                autofocus
            >

            <button type="submit">VERIFY &amp; SIGN IN</button>
        </form>

        <form method="POST" action="verify-otp.php" style="margin-top: 10px;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
            <input type="hidden" name="action" value="resend">
            <button type="submit" class="btn-secondary">RESEND OTP</button>
        </form>

        <form method="POST" action="verify-otp.php" style="margin-top: 10px;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
            <input type="hidden" name="action" value="cancel">
            <button type="submit" class="btn-link">Back to Login</button>
        </form>

    </div>

    <script src="assets/js/validation.js?v=4"></script>

</body>

</html>
