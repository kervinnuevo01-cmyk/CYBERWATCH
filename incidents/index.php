<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();
requirePermission("incidents.view_all");

$filterStatus = trim($_GET['status'] ?? '');
$filterSeverity = trim($_GET['severity'] ?? '');
$filterCategory = trim($_GET['category'] ?? '');
$filterSearch = trim($_GET['q'] ?? '');

$where = [];
$params = [];

if ($filterStatus !== '' && in_array($filterStatus, getIncidentStatuses(), true)) {
    $where[] = "i.status = ?";
    $params[] = $filterStatus;
}

if ($filterSeverity !== '' && in_array($filterSeverity, getSeverityLevels(), true)) {
    $where[] = "i.severity = ?";
    $params[] = $filterSeverity;
}

if ($filterCategory !== '' && in_array($filterCategory, getIncidentCategories(), true)) {
    $where[] = "i.incident_type = ?";
    $params[] = $filterCategory;
}

if ($filterSearch !== '') {
    $where[] = "(i.reference_number LIKE ? OR i.title LIKE ? OR i.affected_system LIKE ? OR reporter.full_name LIKE ?)";
    $like = "%" . $filterSearch . "%";
    $params[] = $like;
    $params[] = $like;
    $params[] = $like;
    $params[] = $like;
}

$sql = "
    SELECT
        i.incident_id,
        i.reference_number,
        i.title,
        i.incident_type,
        i.affected_system,
        i.date_occurred,
        i.severity,
        i.likelihood,
        i.impact,
        i.risk_score,
        i.risk_level,
        i.status,
        i.created_at,
        d.department_name,
        reporter.full_name AS reporter_name,
        assignee.full_name AS assignee_name
    FROM incidents i
    INNER JOIN users reporter ON i.user_id = reporter.user_id
    LEFT JOIN departments d ON i.department_id = d.department_id
    LEFT JOIN users assignee ON i.assigned_to = assignee.user_id
";

if (!empty($where)) {
    $sql .= " WHERE " . implode(" AND ", $where);
}

$sql .= " ORDER BY i.created_at DESC, i.incident_id DESC";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$incidents = $stmt->fetchAll(PDO::FETCH_ASSOC);

$canAssign = hasPermission('incidents.assign') || hasPermission('incidents.view_all');
$canUpdateStatus = hasPermission('incidents.status.update_all');
$canUpdateRisk = hasPermission('incidents.investigate_all');
$canChangeSeverity = hasPermission('incidents.severity.change');
$canReopen = hasPermission('incidents.reopen');

renderAppHead("Incident Management");
renderAppHeader("incidents");
?>

<div class="cw-page-head">
    <div>
        <h1>Incident Management</h1>
        <p>Monitor, assign, assess risk, and track all organization-wide security incidents.</p>
    </div>
    <div class="cw-actions">
        <?php if (hasPermission('reports.generate_all')): ?>
            <a href="reports.php" class="cw-btn cw-btn-outline">Generate Report</a>
        <?php endif; ?>
        <?php if (hasPermission('incidents.submit')): ?>
            <a href="submit.php" class="cw-btn cw-btn-primary">+ Report Incident</a>
        <?php endif; ?>
    </div>
</div>

<section class="cw-panel">
    <form method="GET" class="cw-filter-bar">
        <input type="text" name="q" value="<?= e($filterSearch) ?>" placeholder="Search ref #, title, system, reporter...">

        <select name="category">
            <option value="">All Categories</option>
            <?php foreach (getIncidentCategories() as $cat): ?>
                <option value="<?= e($cat) ?>" <?= $filterCategory === $cat ? 'selected' : '' ?>><?= e($cat) ?></option>
            <?php endforeach; ?>
        </select>

        <select name="severity">
            <option value="">All Severities</option>
            <?php foreach (getSeverityLevels() as $sev): ?>
                <option value="<?= e($sev) ?>" <?= $filterSeverity === $sev ? 'selected' : '' ?>><?= e($sev) ?></option>
            <?php endforeach; ?>
        </select>

        <select name="status">
            <option value="">All Statuses</option>
            <?php foreach (getIncidentStatuses() as $st): ?>
                <option value="<?= e($st) ?>" <?= $filterStatus === $st ? 'selected' : '' ?>><?= e($st) ?></option>
            <?php endforeach; ?>
        </select>

        <button type="submit" class="cw-btn cw-btn-primary">Filter</button>
        <a href="index.php" class="cw-btn cw-btn-outline">Reset</a>
    </form>

    <div class="cw-table-wrap" style="margin-top: 18px;">
        <table class="cw-table">
            <thead>
                <tr>
                    <th>Ref #</th>
                    <th>Title</th>
                    <th>Category</th>
                    <th>Department</th>
                    <th>Reporter</th>
                    <th>Assigned To</th>
                    <th>Severity</th>
                    <th>Risk</th>
                    <th>Status</th>
                    <th>Actions</th>
                </tr>
            </thead>
            <tbody>
            <?php if (count($incidents) > 0): ?>
                <?php foreach ($incidents as $incident): ?>
                    <?php $isClosed = ($incident['status'] === 'Closed'); ?>
                    <tr>
                        <td><code><?= e($incident['reference_number']) ?></code></td>
                        <td><?= e($incident['title']) ?></td>
                        <td><?= e($incident['incident_type']) ?></td>
                        <td><?= e($incident['department_name'] ?? 'N/A') ?></td>
                        <td><?= e($incident['reporter_name']) ?></td>
                        <td><?= e($incident['assignee_name'] ?? 'Unassigned') ?></td>
                        <td>
                            <span class="cw-badge <?= e(badgeClass($incident['severity'])) ?>">
                                <?= e($incident['severity']) ?>
                            </span>
                        </td>
                        <td>
                            <?php if ($incident['risk_score'] !== null): ?>
                                <span class="cw-badge <?= e(badgeClass($incident['risk_level'])) ?>">
                                    <?= e($incident['risk_level']) ?> (<?= e($incident['risk_score']) ?>/25)
                                </span>
                            <?php else: ?>
                                <span class="cw-badge badge-neutral">Unassessed</span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <span class="cw-badge <?= e(badgeClass($incident['status'])) ?>">
                                <?= e($incident['status']) ?>
                            </span>
                        </td>
                        <td>
                            <div class="cw-table-actions">
                                <a class="cw-btn cw-btn-primary cw-btn-sm" href="view.php?id=<?= urlencode((string)$incident['incident_id']) ?>">View</a>

                                <?php if (!$isClosed): ?>
                                    <?php if ($canAssign): ?>
                                        <a class="cw-btn cw-btn-outline cw-btn-sm" href="assign.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Assign</a>
                                    <?php endif; ?>
                                    <?php if ($canUpdateStatus): ?>
                                        <a class="cw-btn cw-btn-outline cw-btn-sm" href="update-status.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Status</a>
                                    <?php endif; ?>
                                    <?php if ($canChangeSeverity): ?>
                                        <a class="cw-btn cw-btn-outline cw-btn-sm" href="update-severity.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Severity</a>
                                    <?php endif; ?>
                                    <?php if ($canUpdateRisk): ?>
                                        <a class="cw-btn cw-btn-outline cw-btn-sm" href="update-risk.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Risk</a>
                                    <?php endif; ?>
                                <?php elseif ($canReopen): ?>
                                    <a class="cw-btn cw-btn-danger cw-btn-sm" href="reopen.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Reopen</a>
                                <?php endif; ?>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php else: ?>
                <tr>
                    <td colspan="10" class="cw-empty">No incident reports match the current filters.</td>
                </tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<?php renderAppFooter(); ?>
