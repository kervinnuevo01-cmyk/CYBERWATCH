<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requirePermission('users.manage');

$success = "";
$error = "";

// Process form submissions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!verifyCSRFToken($_POST['csrf_token'] ?? null)) {

        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token submitted in admin/users.php.");
        $error = "Invalid security token. Please refresh the page and try again.";

    } else {

        $action = $_POST['action'] ?? '';

        try {

            // CREATE USER
            if ($action === 'create') {

                $fullName = trim($_POST['full_name'] ?? '');
                $username = trim($_POST['username'] ?? '');
                $email = trim($_POST['email'] ?? '');
                $password = $_POST['password'] ?? '';
                $roleId = filter_var($_POST['role_id'] ?? null, FILTER_VALIDATE_INT);
                $departmentId = $_POST['department_id'] ?? '';

                if (
                    $fullName === '' ||
                    $username === '' ||
                    $email === '' ||
                    $password === '' ||
                    !$roleId
                ) {
                    throw new Exception("Please complete all required fields.");
                }

                if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    throw new Exception("Invalid email address.");
                }

                if (!preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)) {
                    throw new Exception("Username must be 3-50 characters and contain only letters, numbers, dots, underscores, or hyphens.");
                }

                if (strlen($password) < 12) {
                    throw new Exception("Password must contain at least 12 characters.");
                }

                $roleCheck = $pdo->prepare("SELECT role_id FROM roles WHERE role_id = ?");
                $roleCheck->execute([$roleId]);
                if (!$roleCheck->fetch()) {
                    throw new Exception("Invalid user role.");
                }

                $departmentId = $departmentId === ''
                    ? null
                    : filter_var($departmentId, FILTER_VALIDATE_INT);

                if ($departmentId !== null && !$departmentId) {
                    throw new Exception("Invalid department.");
                }

                $check = $pdo->prepare("
                    SELECT user_id FROM users
                    WHERE username = ? OR email = ?
                ");
                $check->execute([$username, $email]);

                if ($check->fetch()) {
                    throw new Exception("Username or email already exists.");
                }

                $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

                $stmt = $pdo->prepare("
                    INSERT INTO users
                    (role_id, department_id, full_name, username, email, password)
                    VALUES (?, ?, ?, ?, ?, ?)
                ");
                $stmt->execute([
                    $roleId,
                    $departmentId,
                    $fullName,
                    $username,
                    $email,
                    $hashedPassword
                ]);

                logAudit(
                    "USER_CREATED",
                    "Created user account for " . $fullName . " (Username: " . $username . ")"
                );

                $success = "User account created successfully.";

            }

            // ACTIVATE OR DEACTIVATE USER
            elseif ($action === 'toggle_status') {

                $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);

                if (!$targetId || $targetId === (int)currentUserId()) {
                    throw new Exception("You cannot deactivate your own account.");
                }

                $checkUser = $pdo->prepare("
                    SELECT user_id, full_name, account_status
                    FROM users
                    WHERE user_id = ?
                ");
                $checkUser->execute([$targetId]);
                $targetUser = $checkUser->fetch(PDO::FETCH_ASSOC);

                if (!$targetUser) {
                    throw new Exception("User not found.");
                }

                $oldStatus = $targetUser["account_status"];
                $newStatus = ($oldStatus === "Active") ? "Inactive" : "Active";

                $stmt = $pdo->prepare("
                    UPDATE users
                    SET account_status = ?
                    WHERE user_id = ?
                ");
                $stmt->execute([$newStatus, $targetId]);

                logAudit(
                    "USER_ACCOUNT_STATUS_CHANGED",
                    "Changed account status for user #" . $targetId .
                    " (" . $targetUser["full_name"] . ")" .
                    " from " . $oldStatus . " to " . $newStatus
                );

                $success = "User account status updated.";

            }

            // UPDATE USER INFORMATION
            elseif ($action === 'update_user') {

                $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
                $fullName = trim($_POST['full_name'] ?? '');
                $email = trim($_POST['email'] ?? '');
                $roleId = filter_var($_POST['role_id'] ?? null, FILTER_VALIDATE_INT);

                $departmentId = $_POST['department_id'] ?? '';
                $departmentId = $departmentId === ''
                    ? null
                    : filter_var($departmentId, FILTER_VALIDATE_INT);

                if (
                    !$targetId ||
                    $fullName === '' ||
                    !filter_var($email, FILTER_VALIDATE_EMAIL) ||
                    !$roleId ||
                    ($departmentId !== null && !$departmentId)
                ) {
                    throw new Exception("Please enter valid user information.");
                }

                $roleCheck = $pdo->prepare("SELECT role_id FROM roles WHERE role_id = ?");
                $roleCheck->execute([$roleId]);
                if (!$roleCheck->fetch()) {
                    throw new Exception("Invalid user role.");
                }

                if ($targetId === (int)currentUserId() && $roleId !== 1) {
                    throw new Exception("You cannot remove your own administrator role.");
                }

                $check = $pdo->prepare("
                    SELECT user_id FROM users
                    WHERE email = ? AND user_id != ?
                ");
                $check->execute([$email, $targetId]);

                if ($check->fetch()) {
                    throw new Exception("Email address is already in use.");
                }

                $stmt = $pdo->prepare("
                    UPDATE users
                    SET full_name = ?,
                        email = ?,
                        role_id = ?,
                        department_id = ?
                    WHERE user_id = ?
                ");
                $stmt->execute([
                    $fullName,
                    $email,
                    $roleId,
                    $departmentId,
                    $targetId
                ]);

                logAudit(
                    "USER_UPDATED",
                    "Updated information for user #" . $targetId . " (" . $fullName . ")"
                );

                $success = "User information updated.";

            }

            // RESET PASSWORD
            elseif ($action === 'reset_password') {

                $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
                $newPassword = $_POST['new_password'] ?? '';

                if (!$targetId || strlen($newPassword) < 12) {
                    throw new Exception("New password must contain at least 12 characters.");
                }

                $checkUser = $pdo->prepare("SELECT full_name FROM users WHERE user_id = ?");
                $checkUser->execute([$targetId]);
                $targetName = $checkUser->fetchColumn();

                if (!$targetName) {
                    throw new Exception("User not found.");
                }

                $hashedPassword = password_hash($newPassword, PASSWORD_DEFAULT);

                $stmt = $pdo->prepare("UPDATE users SET password = ? WHERE user_id = ?");
                $stmt->execute([$hashedPassword, $targetId]);

                logAudit(
                    "USER_PASSWORD_RESET",
                    "Reset password for user #" . $targetId . " (" . $targetName . ")"
                );

                $success = "Password reset successfully for " . $targetName . ".";

            }

            // CREATE DEPARTMENT
            elseif ($action === 'create_department') {

                $deptName = trim($_POST['department_name'] ?? '');

                if ($deptName === '' || strlen($deptName) > 100) {
                    throw new Exception("Please enter a valid department name (max 100 characters).");
                }

                $dup = $pdo->prepare("SELECT department_id FROM departments WHERE department_name = ?");
                $dup->execute([$deptName]);
                if ($dup->fetch()) {
                    throw new Exception("Department already exists.");
                }

                $stmt = $pdo->prepare("INSERT INTO departments (department_name) VALUES (?)");
                $stmt->execute([$deptName]);

                logAudit("DEPARTMENT_CREATED", "Created department: " . $deptName);

                $success = "Department added successfully.";

            }

            // GRANT ADDITIONAL PERMISSION
            elseif ($action === 'grant_permission') {

                $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
                $permissionId = filter_var($_POST['permission_id'] ?? null, FILTER_VALIDATE_INT);

                if (!$targetId || !$permissionId) {
                    throw new Exception("Invalid user or permission.");
                }

                $stmt = $pdo->prepare("
                    INSERT IGNORE INTO user_permissions
                    (user_id, permission_id)
                    VALUES (?, ?)
                ");
                $stmt->execute([$targetId, $permissionId]);

                $permissionCheck = $pdo->prepare("
                    SELECT permission_key
                    FROM permissions
                    WHERE permission_id = ?
                ");
                $permissionCheck->execute([$permissionId]);
                $permissionName = $permissionCheck->fetchColumn();

                logAudit(
                    "PERMISSION_GRANTED",
                    "Granted permission " . $permissionName . " to user #" . $targetId
                );

                $success = "Additional permission granted.";

            }

            // REVOKE ADDITIONAL PERMISSION
            elseif ($action === 'revoke_permission') {

                $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
                $permissionId = filter_var($_POST['permission_id'] ?? null, FILTER_VALIDATE_INT);

                if (!$targetId || !$permissionId) {
                    throw new Exception("Invalid user or permission.");
                }

                $stmt = $pdo->prepare("
                    DELETE FROM user_permissions
                    WHERE user_id = ? AND permission_id = ?
                ");
                $stmt->execute([$targetId, $permissionId]);

                $permissionCheck = $pdo->prepare("
                    SELECT permission_key
                    FROM permissions
                    WHERE permission_id = ?
                ");
                $permissionCheck->execute([$permissionId]);
                $permissionName = $permissionCheck->fetchColumn();

                logAudit(
                    "PERMISSION_REVOKED",
                    "Revoked permission " . $permissionName . " from user #" . $targetId
                );

                $success = "Additional permission revoked.";

            } else {
                throw new Exception("Invalid operation.");
            }

        } catch (Throwable $ex) {

            $error = $ex->getMessage();

        }

    }

}

// Retrieve users
$users = $pdo->query("
    SELECT
        users.user_id,
        users.full_name,
        users.username,
        users.email,
        users.account_status,
        users.role_id,
        users.department_id,
        roles.role_name,
        departments.department_name
    FROM users
    INNER JOIN roles
        ON users.role_id = roles.role_id
    LEFT JOIN departments
        ON users.department_id = departments.department_id
    ORDER BY users.user_id DESC
")->fetchAll();

$roles = $pdo->query("SELECT * FROM roles ORDER BY role_id")->fetchAll();
$departments = $pdo->query("SELECT * FROM departments ORDER BY department_name")->fetchAll();
$permissions = $pdo->query("SELECT * FROM permissions ORDER BY permission_key")->fetchAll();
$extraPermissions = $pdo->query("
    SELECT
        user_permissions.user_id,
        permissions.permission_id,
        permissions.permission_key
    FROM user_permissions
    INNER JOIN permissions
        ON user_permissions.permission_id = permissions.permission_id
")->fetchAll();

$csrfToken = generateCSRFToken();

renderAppHead("User Management");
renderAppHeader("users");
?>

<div class="cw-page-head">
    <div>
        <h1>User &amp; Department Management</h1>
        <p>Create accounts, assign RBAC roles, manage departments, and enforce access control.</p>
    </div>
</div>

<?php if ($success): ?>
    <div class="cw-alert cw-alert-success"><?= e($success) ?></div>
<?php endif; ?>

<?php if ($error): ?>
    <div class="cw-alert cw-alert-error"><?= e($error) ?></div>
<?php endif; ?>

<div class="cw-grid-2">
    <section class="cw-panel">
        <h2>Create New User</h2>
        <form method="POST" data-validate="create-user" novalidate>
            <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <input type="hidden" name="action" value="create">

            <div class="cw-form-group">
                <label for="create_full_name">Full Name *</label>
                <input type="text" id="create_full_name" name="full_name" maxlength="150" required>
            </div>

            <div class="cw-form-group">
                <label for="create_username">Username *</label>
                <input type="text" id="create_username" name="username" minlength="3" maxlength="50" required>
            </div>

            <div class="cw-form-group">
                <label for="create_email">Email Address *</label>
                <input type="email" id="create_email" name="email" maxlength="150" required>
            </div>

            <div class="cw-form-group">
                <label for="create_password">Temporary Password (min. 12 chars) *</label>
                <input type="password" id="create_password" name="password" minlength="12" autocomplete="new-password" required>
            </div>

            <div class="cw-form-row">
                <div class="cw-form-group">
                    <label for="create_role">User Role *</label>
                    <select id="create_role" name="role_id" required>
                        <option value="">Select Role</option>
                        <?php foreach ($roles as $role): ?>
                            <option value="<?= e($role['role_id']) ?>"><?= e($role['role_name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="cw-form-group">
                    <label for="create_dept">Department</label>
                    <select id="create_dept" name="department_id">
                        <option value="">No Department</option>
                        <?php foreach ($departments as $department): ?>
                            <option value="<?= e($department['department_id']) ?>"><?= e($department['department_name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>

            <button type="submit" class="cw-btn cw-btn-primary">Create User Account</button>
        </form>
    </section>

    <section class="cw-panel">
        <h2>Departments</h2>
        <p class="cw-muted">Departments are used for user profiles and department-level incident tracking.</p>

        <form method="POST" class="cw-inline-form" style="margin-top: 16px;">
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <input type="hidden" name="action" value="create_department">
            <input type="text" name="department_name" placeholder="New department name" maxlength="100" required>
            <button type="submit" class="cw-btn cw-btn-primary">Add Department</button>
        </form>

        <div class="cw-tag-list" style="margin-top: 18px;">
            <?php foreach ($departments as $department): ?>
                <span class="cw-tag"><?= e($department['department_name']) ?></span>
            <?php endforeach; ?>
        </div>
    </section>
</div>

<section class="cw-panel">
    <h2>Registered Users (<?= count($users) ?>)</h2>
    <div class="cw-table-wrap">
        <table class="cw-table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Name</th>
                    <th>Username</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Department</th>
                    <th>Status</th>
                    <th>Manage</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($users as $user): ?>
                <tr>
                    <td>#<?= e($user['user_id']) ?></td>
                    <td><?= e($user['full_name']) ?></td>
                    <td><code><?= e($user['username']) ?></code></td>
                    <td><?= e($user['email']) ?></td>
                    <td><?= e($user['role_name']) ?></td>
                    <td><?= e($user['department_name'] ?? 'None') ?></td>
                    <td>
                        <span class="cw-badge <?= e(badgeClass($user['account_status'])) ?>">
                            <?= e($user['account_status']) ?>
                        </span>
                    </td>
                    <td>
                        <details class="cw-details">
                            <summary>Manage</summary>
                            <div class="cw-details-body">
                                <h4>Edit User</h4>
                                <form method="POST">
                                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="update_user">
                                    <input type="hidden" name="user_id" value="<?= e($user['user_id']) ?>">

                                    <div class="cw-form-group">
                                        <label>Full Name</label>
                                        <input type="text" name="full_name" value="<?= e($user['full_name']) ?>" required>
                                    </div>
                                    <div class="cw-form-group">
                                        <label>Email</label>
                                        <input type="email" name="email" value="<?= e($user['email']) ?>" required>
                                    </div>
                                    <div class="cw-form-group">
                                        <label>Role</label>
                                        <select name="role_id" required>
                                            <?php foreach ($roles as $role): ?>
                                                <option value="<?= e($role['role_id']) ?>" <?= $user['role_id'] == $role['role_id'] ? 'selected' : '' ?>>
                                                    <?= e($role['role_name']) ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <div class="cw-form-group">
                                        <label>Department</label>
                                        <select name="department_id">
                                            <option value="">No Department</option>
                                            <?php foreach ($departments as $department): ?>
                                                <option value="<?= e($department['department_id']) ?>" <?= $user['department_id'] == $department['department_id'] ? 'selected' : '' ?>>
                                                    <?= e($department['department_name']) ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <button type="submit" class="cw-btn cw-btn-primary cw-btn-sm">Save Changes</button>
                                </form>

                                <hr class="cw-divider">
                                <h4>Reset Password</h4>
                                <form method="POST">
                                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="reset_password">
                                    <input type="hidden" name="user_id" value="<?= e($user['user_id']) ?>">
                                    <div class="cw-form-group">
                                        <input type="password" name="new_password" minlength="12" placeholder="New password (12+ chars)" required>
                                    </div>
                                    <button type="submit" class="cw-btn cw-btn-outline cw-btn-sm">Reset Password</button>
                                </form>

                                <hr class="cw-divider">
                                <h4>Account Status</h4>
                                <form method="POST">
                                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="toggle_status">
                                    <input type="hidden" name="user_id" value="<?= e($user['user_id']) ?>">
                                    <button type="submit" class="cw-btn cw-btn-outline cw-btn-sm" <?= $user['user_id'] == currentUserId() ? 'disabled' : '' ?>>
                                        <?= $user['account_status'] === 'Active' ? 'Deactivate Account' : 'Activate Account' ?>
                                    </button>
                                </form>

                                <hr class="cw-divider">
                                <h4>Additional Permissions</h4>
                                <form method="POST">
                                    <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="grant_permission">
                                    <input type="hidden" name="user_id" value="<?= e($user['user_id']) ?>">
                                    <div class="cw-form-group">
                                        <select name="permission_id" required>
                                            <option value="">Select Permission</option>
                                            <?php foreach ($permissions as $permission): ?>
                                                <option value="<?= e($permission['permission_id']) ?>"><?= e($permission['permission_key']) ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <button type="submit" class="cw-btn cw-btn-primary cw-btn-sm">Grant Permission</button>
                                </form>

                                <?php foreach ($extraPermissions as $extra): ?>
                                    <?php if ($extra['user_id'] == $user['user_id']): ?>
                                        <form method="POST" class="cw-perm-pill">
                                            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                                            <input type="hidden" name="action" value="revoke_permission">
                                            <input type="hidden" name="user_id" value="<?= e($user['user_id']) ?>">
                                            <input type="hidden" name="permission_id" value="<?= e($extra['permission_id']) ?>">
                                            <span><code><?= e($extra['permission_key']) ?></code></span>
                                            <button type="submit" class="cw-btn cw-btn-danger cw-btn-sm">Revoke</button>
                                        </form>
                                    <?php endif; ?>
                                <?php endforeach; ?>
                            </div>
                        </details>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</section>

<?php renderAppFooter(); ?>
