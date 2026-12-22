<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/helpers.php";

requirePermission("audit.view");

$filterAction = trim($_GET['action'] ?? '');
$filterUser = trim($_GET['user'] ?? '');
$filterDate = trim($_GET['date'] ?? '');

$where = [];
$params = [];

if ($filterAction !== '') {
    $where[] = "a.action = ?";
    $params[] = $filterAction;
}

if ($filterUser !== '') {
    $where[] = "(u.username LIKE ? OR u.full_name LIKE ?)";
    $like = "%" . $filterUser . "%";
    $params[] = $like;
    $params[] = $like;
}

if ($filterDate !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filterDate)) {
    $where[] = "DATE(a.created_at) = ?";
    $params[] = $filterDate;
}

$sql = "
    SELECT
        a.log_id,
        a.user_id,
        a.action,
        a.details,
        a.ip_address,
        a.created_at,
        u.username,
        u.full_name,
        r.role_name
    FROM audit_logs a
    LEFT JOIN users u ON a.user_id = u.user_id
    LEFT JOIN roles r ON u.role_id = r.role_id
";

if (!empty($where)) {
    $sql .= " WHERE " . implode(" AND ", $where);
}

$sql .= " ORDER BY a.created_at DESC, a.log_id DESC LIMIT 250";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$logs = $stmt->fetchAll(PDO::FETCH_ASSOC);

$actions = $pdo->query("SELECT DISTINCT action FROM audit_logs ORDER BY action ASC")->fetchAll(PDO::FETCH_COLUMN);

// Threat Monitoring: Login attempts & security alerts
$loginAttempts = $pdo->query("
    SELECT
        la.attempt_id,
        la.user_id,
        la.username,
        la.ip_address,
        la.attempt_status,
        la.attempted_at,
        u.full_name
    FROM login_attempts la
    LEFT JOIN users u ON la.user_id = u.user_id
    ORDER BY la.attempted_at DESC, la.attempt_id DESC
    LIMIT 30
")->fetchAll(PDO::FETCH_ASSOC);

$threatCounts = $pdo->query("
    SELECT
        (SELECT COUNT(*) FROM login_attempts WHERE attempt_status = 'Failed') AS total_failed_logins,
        (SELECT COUNT(*) FROM login_attempts WHERE attempt_status = 'Success') AS total_success_logins,
        (SELECT COUNT(*) FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS') AS total_unauthorized,
        (SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGIN_BLOCKED') AS total_blocked
")->fetch(PDO::FETCH_ASSOC);

renderAppHead("Security Audit Trail & Threat Monitoring");
renderAppHeader("audit");
?>

<div class="cw-page-head">
    <div>
        <h1>Security Audit Trail &amp; Threat Monitoring</h1>
        <p>Monitor user authentication attempts, unauthorized access alerts, and all system modifications.</p>
    </div>
</div>

<section class="cw-stat-grid">
    <div class="cw-stat-card cw-stat-ok">
        <span class="cw-stat-label">Successful Logins</span>
        <strong class="cw-stat-val"><?= (int)$threatCounts['total_success_logins'] ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-warn">
        <span class="cw-stat-label">Failed Login Attempts</span>
        <strong class="cw-stat-val"><?= (int)$threatCounts['total_failed_logins'] ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-crit">
        <span class="cw-stat-label">Lockout Events</span>
        <strong class="cw-stat-val"><?= (int)$threatCounts['total_blocked'] ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-crit">
        <span class="cw-stat-label">Unauthorized Access Attempts</span>
        <strong class="cw-stat-val"><?= (int)$threatCounts['total_unauthorized'] ?></strong>
    </div>
</section>

<section class="cw-panel">
    <h2>System Audit Logs (Latest <?= count($logs) ?>)</h2>

    <form method="GET" class="cw-filter-bar">
        <select name="action">
            <option value="">All Actions</option>
            <?php foreach ($actions as $act): ?>
                <option value="<?= e($act) ?>" <?= $filterAction === $act ? 'selected' : '' ?>><?= e($act) ?></option>
            <?php endforeach; ?>
        </select>

        <input type="text" name="user" value="<?= e($filterUser) ?>" placeholder="Filter by username or name...">
        <input type="date" name="date" value="<?= e($filterDate) ?>">

        <button type="submit" class="cw-btn cw-btn-primary">Filter Logs</button>
        <a href="index.php" class="cw-btn cw-btn-outline">Reset</a>
    </form>

    <?php if (count($logs) > 0): ?>
        <div class="cw-table-wrap" style="margin-top: 16px;">
            <table class="cw-table">
                <thead>
                    <tr>
                        <th>Log ID</th>
                        <th>User</th>
                        <th>Role</th>
                        <th>Action</th>
                        <th>Details</th>
                        <th>IP Address</th>
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($logs as $log): ?>
                        <?php
                        $isAlert = in_array($log["action"], ["UNAUTHORIZED_ACCESS", "LOGIN_BLOCKED", "LOGIN_FAILED", "CSRF_VALIDATION_FAILED"], true);
                        ?>
                        <tr>
                            <td>#<?= e($log["log_id"]) ?></td>
                            <td>
                                <?php if ($log["full_name"]): ?>
                                    <?= e($log["full_name"]) ?> (<code><?= e($log["username"]) ?></code>)
                                <?php else: ?>
                                    <span class="cw-muted">Anonymous / System</span>
                                <?php endif; ?>
                            </td>
                            <td><?= e($log["role_name"] ?? "N/A") ?></td>
                            <td>
                                <span class="cw-badge <?= $isAlert ? 'badge-critical' : 'badge-reported' ?>">
                                    <?= e($log["action"]) ?>
                                </span>
                            </td>
                            <td><?= nl2br(e($log["details"])) ?></td>
                            <td><code><?= e($log["ip_address"] ?? "N/A") ?></code></td>
                            <td><?= e($log["created_at"]) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <p class="cw-empty">No audit records match the selected criteria.</p>
    <?php endif; ?>
</section>

<section class="cw-panel">
    <h2>Recent Login Attempts (Latest 30)</h2>
    <p class="cw-muted">Tracks authentication activity and helps detect brute-force or credential stuffing attacks.</p>

    <?php if (count($loginAttempts) > 0): ?>
        <div class="cw-table-wrap" style="margin-top: 16px;">
            <table class="cw-table">
                <thead>
                    <tr>
                        <th>Attempt ID</th>
                        <th>Username</th>
                        <th>Account Name</th>
                        <th>Status</th>
                        <th>IP Address</th>
                        <th>Attempted At</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($loginAttempts as $attempt): ?>
                        <tr>
                            <td>#<?= e($attempt["attempt_id"]) ?></td>
                            <td><code><?= e($attempt["username"]) ?></code></td>
                            <td><?= e($attempt["full_name"] ?? "Unrecognized") ?></td>
                            <td>
                                <span class="cw-badge <?= e(badgeClass($attempt["attempt_status"])) ?>">
                                    <?= e($attempt["attempt_status"]) ?>
                                </span>
                            </td>
                            <td><code><?= e($attempt["ip_address"] ?? "N/A") ?></code></td>
                            <td><?= e($attempt["attempted_at"]) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <p class="cw-empty">No login attempts recorded yet.</p>
    <?php endif; ?>
</section>

<?php renderAppFooter(); ?>
