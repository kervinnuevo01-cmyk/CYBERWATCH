<?php

require_once __DIR__ . "/includes/permissions.php";
require_once __DIR__ . "/includes/csrf.php";
require_once __DIR__ . "/includes/helpers.php";

requireLogin();

if (currentUserRole() === 'System Administrator') {
    logAudit("UNAUTHORIZED_ACCESS", "System Administrator blocked from profile.php.");
    http_response_code(403);
    exit("Access Denied: Profile page is disabled for System Administrators.");
}

$userId = (int) currentUserId();

$profileSuccess = "";
$profileError = "";
$passwordSuccess = "";
$passwordError = "";
$fieldErrors = [];

$stmt = $pdo->prepare("
    SELECT
        u.user_id,
        u.full_name,
        u.username,
        u.email,
        u.password,
        u.account_status,
        r.role_name,
        d.department_name
    FROM users u
    INNER JOIN roles r ON u.role_id = r.role_id
    LEFT JOIN departments d ON u.department_id = d.department_id
    WHERE u.user_id = ?
    LIMIT 1
");
$stmt->execute([$userId]);
$user = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$user) {
    $_SESSION = [];
    session_destroy();
    header("Location: login.php");
    exit;
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? null)) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token submitted on profile.php.");
        $profileError = "Invalid security token. Please refresh the page and try again.";
    } else {

        $action = $_POST["action"] ?? "";

        if ($action === "update_profile") {

            $fullName = trim($_POST["full_name"] ?? "");
            $username = trim($_POST["username"] ?? "");
            $email = trim($_POST["email"] ?? "");

            if ($fullName === "") {
                $fieldErrors["full_name"] = "Full name is required.";
            } elseif (strlen($fullName) > 150) {
                $fieldErrors["full_name"] = "Full name must not exceed 150 characters.";
            }

            if ($username === "") {
                $fieldErrors["username"] = "Username is required.";
            } elseif (!preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)) {
                $fieldErrors["username"] = "Username must be 3-50 characters (letters, numbers, dots, underscores, hyphens).";
            }

            if ($email === "") {
                $fieldErrors["email"] = "Email address is required.";
            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 150) {
                $fieldErrors["email"] = "Please enter a valid email address.";
            }

            if (empty($fieldErrors)) {
                $dupStmt = $pdo->prepare("
                    SELECT user_id, username, email
                    FROM users
                    WHERE (username = ? OR email = ?)
                      AND user_id != ?
                    LIMIT 1
                ");
                $dupStmt->execute([$username, $email, $userId]);
                $dup = $dupStmt->fetch(PDO::FETCH_ASSOC);

                if ($dup) {
                    if (strcasecmp($dup["username"], $username) === 0) {
                        $fieldErrors["username"] = "This username is already taken.";
                    }
                    if (strcasecmp($dup["email"], $email) === 0) {
                        $fieldErrors["email"] = "This email address is already registered to another account.";
                    }
                }
            }

            if (!empty($fieldErrors)) {
                $profileError = "Please fix the highlighted fields in Account Information.";
                $user["full_name"] = $fullName;
                $user["username"] = $username;
                $user["email"] = $email;
            } else {
                $oldEmail = $user["email"];

                $upd = $pdo->prepare("
                    UPDATE users
                    SET full_name = ?,
                        username = ?,
                        email = ?
                    WHERE user_id = ?
                ");
                $upd->execute([$fullName, $username, $email, $userId]);

                // Update session data after saving
                $_SESSION["full_name"] = $fullName;
                $_SESSION["username"] = $username;
                $_SESSION["email"] = $email;

                $auditNote = "Updated profile information (Username: {$username}).";
                if (strcasecmp($oldEmail, $email) !== 0) {
                    $auditNote .= " Email updated for future OTP delivery.";
                }

                logAudit("PROFILE_UPDATED", $auditNote);

                $stmt->execute([$userId]);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);
                $profileSuccess = "Account information updated successfully."
                    . (strcasecmp($oldEmail, $email) !== 0 ? " Your next login OTP will be sent to your new email address." : "");
            }

        } elseif ($action === "change_password") {

            $currentPassword = $_POST["current_password"] ?? "";
            $newPassword = $_POST["new_password"] ?? "";
            $confirmPassword = $_POST["confirm_password"] ?? "";

            if ($currentPassword === "") {
                $fieldErrors["current_password"] = "Current password is required.";
            } elseif (!password_verify($currentPassword, $user["password"])) {
                $fieldErrors["current_password"] = "Current password is incorrect.";
                logAudit("PASSWORD_CHANGE_FAILED", "Failed password change attempt: incorrect current password.");
            }

            if ($newPassword === "") {
                $fieldErrors["new_password"] = "New password is required.";
            } elseif (
                strlen($newPassword) < 8 ||
                !preg_match('/[A-Za-z]/', $newPassword) ||
                !preg_match('/[0-9]/', $newPassword)
            ) {
                $fieldErrors["new_password"] = "New password must be at least 8 characters and include both letters and numbers.";
            }

            if ($confirmPassword === "") {
                $fieldErrors["confirm_password"] = "Please confirm your new password.";
            } elseif ($newPassword !== $confirmPassword) {
                $fieldErrors["confirm_password"] = "New password and confirmation do not match.";
            }

            if (!empty($fieldErrors)) {
                $passwordError = "Unable to update password. Please check the highlighted fields.";
            } else {
                $hashedPassword = password_hash($newPassword, PASSWORD_DEFAULT);

                $updPass = $pdo->prepare("UPDATE users SET password = ? WHERE user_id = ?");
                $updPass->execute([$hashedPassword, $userId]);

                logAudit("PASSWORD_CHANGED", "User changed their account password.");
                $passwordSuccess = "Password changed successfully.";
            }
        }
    }
}

$csrfToken = generateCSRFToken();

renderAppHead("My Profile");
renderAppHeader("profile");
?>

<div class="cw-page-head">
    <div>
        <h1>User Profile Account</h1>
        <p>Manage your account information, OTP delivery email address, and password security.</p>
    </div>
</div>

<div class="cw-grid-2">
    <section class="cw-panel">
        <h2>Account Information</h2>
        <p class="cw-muted" style="margin-bottom: 16px;">
            Role: <strong><?= e($user["role_name"]) ?></strong> &bull;
            Department: <strong><?= e($user["department_name"] ?? "None") ?></strong> &bull;
            Status: <span class="cw-badge <?= e(badgeClass($user["account_status"])) ?>"><?= e($user["account_status"]) ?></span>
        </p>

        <?php if ($profileSuccess): ?>
            <div class="cw-alert cw-alert-success"><?= e($profileSuccess) ?></div>
        <?php endif; ?>

        <?php if ($profileError): ?>
            <div class="cw-alert cw-alert-error js-server-error"><?= e($profileError) ?></div>
        <?php endif; ?>

        <form method="POST" action="profile.php" data-validate="profile-info" novalidate>
            <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <input type="hidden" name="action" value="update_profile">

            <div class="cw-form-group">
                <label for="profile_full_name">Full Name *</label>
                <input
                    type="text"
                    id="profile_full_name"
                    name="full_name"
                    maxlength="150"
                    value="<?= e($user["full_name"]) ?>"
                    class="<?= isset($fieldErrors['full_name']) ? 'cw-input-error' : '' ?>"
                    required
                >
                <?php if (isset($fieldErrors["full_name"])): ?>
                    <span class="cw-field-error"><?= e($fieldErrors["full_name"]) ?></span>
                <?php endif; ?>
            </div>

            <div class="cw-form-group">
                <label for="profile_username">Username *</label>
                <input
                    type="text"
                    id="profile_username"
                    name="username"
                    minlength="3"
                    maxlength="50"
                    value="<?= e($user["username"]) ?>"
                    class="<?= isset($fieldErrors['username']) ? 'cw-input-error' : '' ?>"
                    required
                >
                <?php if (isset($fieldErrors["username"])): ?>
                    <span class="cw-field-error"><?= e($fieldErrors["username"]) ?></span>
                <?php endif; ?>
            </div>

            <div class="cw-form-group">
                <label for="profile_email">Email Address (Used for Login OTP) *</label>
                <input
                    type="email"
                    id="profile_email"
                    name="email"
                    maxlength="150"
                    value="<?= e($user["email"]) ?>"
                    class="<?= isset($fieldErrors['email']) ? 'cw-input-error' : '' ?>"
                    required
                >
                <?php if (isset($fieldErrors["email"])): ?>
                    <span class="cw-field-error"><?= e($fieldErrors["email"]) ?></span>
                <?php endif; ?>
            </div>

            <button type="submit" class="cw-btn cw-btn-primary">Save Account Information</button>
        </form>
    </section>

    <section class="cw-panel">
        <h2>Change Password</h2>
        <p class="cw-muted" style="margin-bottom: 16px;">
            Your new password must be at least 8 characters long and include both letters and numbers.
        </p>

        <?php if ($passwordSuccess): ?>
            <div class="cw-alert cw-alert-success"><?= e($passwordSuccess) ?></div>
        <?php endif; ?>

        <?php if ($passwordError): ?>
            <div class="cw-alert cw-alert-error js-server-error"><?= e($passwordError) ?></div>
        <?php endif; ?>

        <form method="POST" action="profile.php" data-validate="change-password" novalidate>
            <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <input type="hidden" name="action" value="change_password">

            <div class="cw-form-group">
                <label for="current_password">Current Password *</label>
                <input
                    type="password"
                    id="current_password"
                    name="current_password"
                    autocomplete="current-password"
                    class="<?= isset($fieldErrors['current_password']) ? 'cw-input-error' : '' ?>"
                    required
                >
                <?php if (isset($fieldErrors["current_password"])): ?>
                    <span class="cw-field-error"><?= e($fieldErrors["current_password"]) ?></span>
                <?php endif; ?>
            </div>

            <div class="cw-form-group">
                <label for="new_password">New Password *</label>
                <input
                    type="password"
                    id="new_password"
                    name="new_password"
                    minlength="8"
                    autocomplete="new-password"
                    class="<?= isset($fieldErrors['new_password']) ? 'cw-input-error' : '' ?>"
                    required
                >
                <?php if (isset($fieldErrors["new_password"])): ?>
                    <span class="cw-field-error"><?= e($fieldErrors["new_password"]) ?></span>
                <?php endif; ?>
            </div>

            <div class="cw-form-group">
                <label for="confirm_password">Confirm New Password *</label>
                <input
                    type="password"
                    id="confirm_password"
                    name="confirm_password"
                    minlength="8"
                    autocomplete="new-password"
                    class="<?= isset($fieldErrors['confirm_password']) ? 'cw-input-error' : '' ?>"
                    required
                >
                <?php if (isset($fieldErrors["confirm_password"])): ?>
                    <span class="cw-field-error"><?= e($fieldErrors["confirm_password"]) ?></span>
                <?php endif; ?>
            </div>

            <button type="submit" class="cw-btn cw-btn-primary">Update Password</button>
        </form>
    </section>
</div>

<?php renderAppFooter(); ?>
