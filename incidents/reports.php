<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();

$canGenerateAll = hasPermission("reports.generate_all");
$canGenerateOwn = hasPermission("reports.generate_own");

if (!$canGenerateAll && !$canGenerateOwn) {
    logAudit("UNAUTHORIZED_ACCESS", "Blocked unauthorized access to incidents/reports.php");
    http_response_code(403);
    exit("Access Denied: You do not have permission to generate reports.");
}

$filterStart = trim($_GET['start_date'] ?? '');
$filterEnd = trim($_GET['end_date'] ?? '');
$filterStatus = trim($_GET['status'] ?? '');
$filterSeverity = trim($_GET['severity'] ?? '');
$filterCategory = trim($_GET['category'] ?? '');
$filterDept = trim($_GET['department_id'] ?? '');

$where = [];
$params = [];

if (!$canGenerateAll) {
    $where[] = "i.user_id = ?";
    $params[] = (int)currentUserId();
}

if ($filterStart !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filterStart)) {
    $where[] = "DATE(i.created_at) >= ?";
    $params[] = $filterStart;
}

if ($filterEnd !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $filterEnd)) {
    $where[] = "DATE(i.created_at) <= ?";
    $params[] = $filterEnd;
}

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

if ($filterDept !== '' && ctype_digit($filterDept)) {
    $where[] = "i.department_id = ?";
    $params[] = (int)$filterDept;
}

$sql = "
    SELECT
        i.incident_id,
        i.reference_number,
        i.title,
        i.incident_type,
        d.department_name,
        i.affected_system,
        i.date_occurred,
        i.severity,
        i.likelihood,
        i.impact,
        i.risk_score,
        i.risk_level,
        i.status,
        i.created_at,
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

// Safe CSV formula neutralization
function safeCsvCell($value): string {
    $str = (string)($value ?? '');
    if ($str !== '' && in_array($str[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
        return "'" . $str;
    }
    return $str;
}

if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    logAudit(
        "REPORT_GENERATED",
        "Exported CSV security incident report (" . count($incidents) . " records, scope: " . ($canGenerateAll ? "All" : "Own") . ")."
    );

    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="cyberwatch_incidents_report_' . date('Ymd_His') . '.csv"');

    $out = fopen('php://output', 'w');
    fputcsv($out, [
        'Reference Number',
        'Title',
        'Category',
        'Affected Department',
        'Affected System',
        'Date Discovered',
        'Reporter',
        'Assigned Analyst',
        'Severity',
        'Likelihood',
        'Impact',
        'Risk Score',
        'Risk Classification',
        'Status',
        'Reported At'
    ]);

    foreach ($incidents as $row) {
        fputcsv($out, [
            safeCsvCell($row['reference_number']),
            safeCsvCell($row['title']),
            safeCsvCell($row['incident_type']),
            safeCsvCell($row['department_name'] ?? 'N/A'),
            safeCsvCell($row['affected_system'] ?? ''),
            safeCsvCell($row['date_occurred']),
            safeCsvCell($row['reporter_name']),
            safeCsvCell($row['assignee_name'] ?? 'Unassigned'),
            safeCsvCell($row['severity']),
            safeCsvCell($row['likelihood'] ?? ''),
            safeCsvCell($row['impact'] ?? ''),
            safeCsvCell($row['risk_score'] ?? ''),
            safeCsvCell($row['risk_level'] ?? 'Unassessed'),
            safeCsvCell($row['status']),
            safeCsvCell($row['created_at'])
        ]);
    }
    fclose($out);
    exit;
}

$departments = $pdo->query("SELECT department_id, department_name FROM departments ORDER BY department_name ASC")->fetchAll();

$totalCount = count($incidents);
$criticalCount = 0;
$openCount = 0;
$closedCount = 0;
foreach ($incidents as $inc) {
    if ($inc['severity'] === 'Critical' || $inc['risk_level'] === 'Critical') {
        $criticalCount++;
    }
    if ($inc['status'] === 'Closed') {
        $closedCount++;
    } else {
        $openCount++;
    }
}

$csvQuery = http_build_query(array_merge($_GET, ['export' => 'csv']));

renderAppHead("Security Incident Reports");
renderAppHeader("reports");
?>

<div class="cw-page-head">
    <div>
        <h1>Security Incident Reports</h1>
        <p><?= $canGenerateAll ? "Organization-wide incident report generator" : "Personal incident report summary" ?> &bull; Generated <?= e(date('Y-m-d H:i:s')) ?></p>
    </div>
    <div class="cw-actions cw-no-print">
        <a href="reports.php?<?= e($csvQuery) ?>" class="cw-btn cw-btn-primary">Export CSV</a>
        <button type="button" class="cw-btn cw-btn-outline" onclick="window.print()">Print Report</button>
    </div>
</div>

<section class="cw-panel cw-no-print">
    <form method="GET" class="cw-filter-bar">
        <input type="date" name="start_date" value="<?= e($filterStart) ?>" aria-label="Start date">
        <input type="date" name="end_date" value="<?= e($filterEnd) ?>" aria-label="End date">

        <select name="category">
            <option value="">All Categories</option>
            <?php foreach (getIncidentCategories() as $cat): ?>
                <option value="<?= e($cat) ?>" <?= $filterCategory === $cat ? 'selected' : '' ?>><?= e($cat) ?></option>
            <?php endforeach; ?>
        </select>

        <select name="department_id">
            <option value="">All Departments</option>
            <?php foreach ($departments as $dept): ?>
                <option value="<?= e($dept['department_id']) ?>" <?= $filterDept === (string)$dept['department_id'] ? 'selected' : '' ?>>
                    <?= e($dept['department_name']) ?>
                </option>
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

        <button type="submit" class="cw-btn cw-btn-primary">Generate</button>
        <a href="reports.php" class="cw-btn cw-btn-outline">Reset</a>
    </form>
</section>

<section class="cw-stat-grid">
    <div class="cw-stat-card">
        <span class="cw-stat-label">Matching Incidents</span>
        <strong class="cw-stat-val"><?= $totalCount ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-warn">
        <span class="cw-stat-label">Not Closed</span>
        <strong class="cw-stat-val"><?= $openCount ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-crit">
        <span class="cw-stat-label">Critical</span>
        <strong class="cw-stat-val"><?= $criticalCount ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-ok">
        <span class="cw-stat-label">Closed</span>
        <strong class="cw-stat-val"><?= $closedCount ?></strong>
    </div>
</section>

<section class="cw-panel">
    <h2>Incident Report Table</h2>
    <div class="cw-table-wrap">
        <table class="cw-table">
            <thead>
                <tr>
                    <th>Ref #</th>
                    <th>Title</th>
                    <th>Category</th>
                    <th>Department</th>
                    <th>Date Discovered</th>
                    <th>Reporter</th>
                    <th>Analyst</th>
                    <th>Severity</th>
                    <th>Risk Score</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                <?php if ($totalCount > 0): ?>
                    <?php foreach ($incidents as $inc): ?>
                        <tr>
                            <td><code><?= e($inc['reference_number']) ?></code></td>
                            <td><?= e($inc['title']) ?></td>
                            <td><?= e($inc['incident_type']) ?></td>
                            <td><?= e($inc['department_name'] ?? 'N/A') ?></td>
                            <td><?= e($inc['date_occurred']) ?></td>
                            <td><?= e($inc['reporter_name']) ?></td>
                            <td><?= e($inc['assignee_name'] ?? 'Unassigned') ?></td>
                            <td><span class="cw-badge <?= e(badgeClass($inc['severity'])) ?>"><?= e($inc['severity']) ?></span></td>
                            <td><?= $inc['risk_score'] !== null ? e($inc['risk_score']) . '/25 (' . e($inc['risk_level']) . ')' : 'N/A' ?></td>
                            <td><span class="cw-badge <?= e(badgeClass($inc['status'])) ?>"><?= e($inc['status']) ?></span></td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr>
                        <td colspan="10" class="cw-empty">No incidents match the selected report criteria.</td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<?php renderAppFooter(); ?>
