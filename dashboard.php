<?php

require_once __DIR__ . "/includes/permissions.php";
require_once __DIR__ . "/includes/csrf.php";
require_once __DIR__ . "/includes/helpers.php";

requireLogin();

$userId = (int) currentUserId();
$fullName = $_SESSION['full_name'];
$role = currentUserRole();

$canViewOrg = hasPermission('incidents.view_all')
    || hasPermission('incidents.investigate_all')
    || hasPermission('audit.view')
    || hasPermission('reports.generate_all');
$canInvestigateAssigned = hasPermission('incidents.investigate_assigned');

if ($canViewOrg) {
    $scopeWhere = "1=1";
    $scopeParams = [];
    $scopeLabel = "Organization-Wide Security Overview";
} elseif ($canInvestigateAssigned) {
    $scopeWhere = "(i.assigned_to = ? OR i.user_id = ?)";
    $scopeParams = [$userId, $userId];
    $scopeLabel = "Assigned & Reported Incidents Overview";
} else {
    $scopeWhere = "i.user_id = ?";
    $scopeParams = [$userId];
    $scopeLabel = "Your Reported Incidents Overview";
}

// Summary counts
$summaryStmt = $pdo->prepare("
    SELECT
        COUNT(*) AS total_incidents,
        SUM(CASE WHEN i.status IN ('Reported', 'Under Investigation', 'Containment', 'Eradication') THEN 1 ELSE 0 END) AS open_incidents,
        SUM(CASE WHEN i.severity = 'Critical' OR i.risk_level = 'Critical' THEN 1 ELSE 0 END) AS critical_incidents,
        SUM(CASE WHEN i.status IN ('Recovery', 'Closed') THEN 1 ELSE 0 END) AS resolved_incidents
    FROM incidents i
    WHERE {$scopeWhere}
");
$summaryStmt->execute($scopeParams);
$summary = $summaryStmt->fetch(PDO::FETCH_ASSOC);

$totalIncidents = (int)($summary['total_incidents'] ?? 0);
$openIncidents = (int)($summary['open_incidents'] ?? 0);
$criticalIncidents = (int)($summary['critical_incidents'] ?? 0);
$resolvedIncidents = (int)($summary['resolved_incidents'] ?? 0);

// Incidents by category
$catStmt = $pdo->prepare("
    SELECT i.incident_type AS label, COUNT(*) AS cnt
    FROM incidents i
    WHERE {$scopeWhere}
    GROUP BY i.incident_type
    ORDER BY cnt DESC, label ASC
");
$catStmt->execute($scopeParams);
$byCategory = $catStmt->fetchAll(PDO::FETCH_ASSOC);

// Incidents by department
$deptStmt = $pdo->prepare("
    SELECT COALESCE(d.department_name, 'Unassigned Dept') AS label, COUNT(*) AS cnt
    FROM incidents i
    LEFT JOIN departments d ON i.department_id = d.department_id
    WHERE {$scopeWhere}
    GROUP BY label
    ORDER BY cnt DESC, label ASC
");
$deptStmt->execute($scopeParams);
$byDepartment = $deptStmt->fetchAll(PDO::FETCH_ASSOC);

// Severity distribution
$sevStmt = $pdo->prepare("
    SELECT i.severity AS label, COUNT(*) AS cnt
    FROM incidents i
    WHERE {$scopeWhere}
    GROUP BY i.severity
");
$sevStmt->execute($scopeParams);
$sevRows = $sevStmt->fetchAll(PDO::FETCH_ASSOC);
$sevMap = ['Critical' => 0, 'High' => 0, 'Medium' => 0, 'Low' => 0];
foreach ($sevRows as $row) {
    if (isset($sevMap[$row['label']])) {
        $sevMap[$row['label']] = (int)$row['cnt'];
    }
}

// Recent incidents
$recentStmt = $pdo->prepare("
    SELECT
        i.incident_id,
        i.reference_number,
        i.title,
        i.incident_type,
        i.severity,
        i.risk_level,
        i.status,
        i.created_at,
        d.department_name
    FROM incidents i
    LEFT JOIN departments d ON i.department_id = d.department_id
    WHERE {$scopeWhere}
    ORDER BY i.created_at DESC, i.incident_id DESC
    LIMIT 6
");
$recentStmt->execute($scopeParams);
$recentIncidents = $recentStmt->fetchAll(PDO::FETCH_ASSOC);

// Threat Monitoring quick stats for Admin / Auditor
$threatStats = null;
if (hasPermission('audit.view')) {
    $threatStats = $pdo->query("
        SELECT
            (SELECT COUNT(*) FROM login_attempts WHERE attempt_status = 'Failed' AND attempted_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)) AS failed_logins_24h,
            (SELECT COUNT(*) FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS' AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)) AS unauthorized_24h,
            (SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGIN_BLOCKED' AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)) AS blocked_24h
    ")->fetch(PDO::FETCH_ASSOC);
}

renderAppHead("Security Dashboard");
renderAppHeader("dashboard");
?>

<div class="cw-page-head">
    <div>
        <h1>Security Dashboard</h1>
        <p><?= e($scopeLabel) ?> &bull; Welcome, <strong><?= e($fullName) ?></strong> (<?= e($role) ?>)</p>
    </div>
    <div class="cw-actions">
        <?php if (hasPermission('incidents.submit')): ?>
            <a href="incidents/submit.php" class="cw-btn cw-btn-primary">+ Report Security Incident</a>
        <?php endif; ?>
        <?php if (hasPermission('reports.generate_all') || hasPermission('reports.generate_own')): ?>
            <a href="incidents/reports.php" class="cw-btn cw-btn-outline">Incident Reports</a>
        <?php endif; ?>
    </div>
</div>

<!-- KPI Cards -->
<section class="cw-stat-grid">
    <div class="cw-stat-card">
        <span class="cw-stat-label">Total Reported Incidents</span>
        <strong class="cw-stat-val"><?= $totalIncidents ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-warn">
        <span class="cw-stat-label">Open / Active Incidents</span>
        <strong class="cw-stat-val"><?= $openIncidents ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-crit">
        <span class="cw-stat-label">Critical Incidents</span>
        <strong class="cw-stat-val"><?= $criticalIncidents ?></strong>
    </div>
    <div class="cw-stat-card cw-stat-ok">
        <span class="cw-stat-label">Resolved / Closed</span>
        <strong class="cw-stat-val"><?= $resolvedIncidents ?></strong>
    </div>
</section>

<?php if ($threatStats !== null): ?>
<section class="cw-panel cw-threat-strip">
    <div class="cw-threat-strip-inner">
        <div>
            <strong>24-Hour Threat Monitoring:</strong>
            <span>Failed Logins: <strong><?= (int)$threatStats['failed_logins_24h'] ?></strong></span> &bull;
            <span>Lockouts: <strong><?= (int)$threatStats['blocked_24h'] ?></strong></span> &bull;
            <span>Unauthorized Access Attempts: <strong><?= (int)$threatStats['unauthorized_24h'] ?></strong></span>
        </div>
        <a href="auditor/index.php" class="cw-btn cw-btn-outline cw-btn-sm">Inspect Audit &amp; Threat Logs</a>
    </div>
</section>
<?php endif; ?>

<!-- Distribution Panels -->
<div class="cw-grid-3">
    <section class="cw-panel">
        <h2>Incidents by Category</h2>
        <?php if (count($byCategory) > 0): ?>
            <div class="cw-bars">
                <?php foreach ($byCategory as $item): ?>
                    <?php $pct = $totalIncidents > 0 ? round(((int)$item['cnt'] / $totalIncidents) * 100) : 0; ?>
                    <div class="cw-bar-row">
                        <div class="cw-bar-meta">
                            <span><?= e($item['label']) ?></span>
                            <strong><?= (int)$item['cnt'] ?> (<?= $pct ?>%)</strong>
                        </div>
                        <div class="cw-bar-track">
                            <div class="cw-bar-fill cw-bar-blue" style="width: <?= $pct ?>%;"></div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php else: ?>
            <p class="cw-muted">No incidents recorded yet.</p>
        <?php endif; ?>
    </section>

    <section class="cw-panel">
        <h2>Incidents by Department</h2>
        <?php if (count($byDepartment) > 0): ?>
            <div class="cw-bars">
                <?php foreach ($byDepartment as $item): ?>
                    <?php $pct = $totalIncidents > 0 ? round(((int)$item['cnt'] / $totalIncidents) * 100) : 0; ?>
                    <div class="cw-bar-row">
                        <div class="cw-bar-meta">
                            <span><?= e($item['label']) ?></span>
                            <strong><?= (int)$item['cnt'] ?> (<?= $pct ?>%)</strong>
                        </div>
                        <div class="cw-bar-track">
                            <div class="cw-bar-fill cw-bar-cyan" style="width: <?= $pct ?>%;"></div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php else: ?>
            <p class="cw-muted">No department data available.</p>
        <?php endif; ?>
    </section>

    <section class="cw-panel">
        <h2>Severity Distribution</h2>
        <div class="cw-bars">
            <?php foreach ($sevMap as $sevLabel => $cnt): ?>
                <?php $pct = $totalIncidents > 0 ? round(($cnt / $totalIncidents) * 100) : 0; ?>
                <div class="cw-bar-row">
                    <div class="cw-bar-meta">
                        <span><span class="cw-badge <?= e(badgeClass($sevLabel)) ?>"><?= e($sevLabel) ?></span></span>
                        <strong><?= $cnt ?> (<?= $pct ?>%)</strong>
                    </div>
                    <div class="cw-bar-track">
                        <div class="cw-bar-fill cw-fill-<?= e(strtolower($sevLabel)) ?>" style="width: <?= $pct ?>%;"></div>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    </section>
</div>

<!-- Recent Incidents -->
<section class="cw-panel">
    <div class="cw-panel-head">
        <h2>Recent Security Incidents</h2>
        <?php if (hasPermission('incidents.view_all')): ?>
            <a href="incidents/index.php">View All &rarr;</a>
        <?php elseif (hasPermission('incidents.investigate_assigned')): ?>
            <a href="incidents/assigned.php">View Assigned &rarr;</a>
        <?php elseif (hasPermission('incidents.view_own')): ?>
            <a href="incidents/my-reports.php">View My Reports &rarr;</a>
        <?php endif; ?>
    </div>

    <?php if (count($recentIncidents) > 0): ?>
        <div class="cw-table-wrap">
            <table class="cw-table">
                <thead>
                    <tr>
                        <th>Ref #</th>
                        <th>Title</th>
                        <th>Category</th>
                        <th>Department</th>
                        <th>Severity</th>
                        <th>Risk Level</th>
                        <th>Status</th>
                        <th>Reported</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($recentIncidents as $inc): ?>
                        <tr>
                            <td><code><?= e($inc['reference_number']) ?></code></td>
                            <td><?= e($inc['title']) ?></td>
                            <td><?= e($inc['incident_type']) ?></td>
                            <td><?= e($inc['department_name'] ?? 'N/A') ?></td>
                            <td><span class="cw-badge <?= e(badgeClass($inc['severity'])) ?>"><?= e($inc['severity']) ?></span></td>
                            <td>
                                <span class="cw-badge <?= e(badgeClass($inc['risk_level'] ?? 'neutral')) ?>">
                                    <?= e($inc['risk_level'] ?? 'Unassessed') ?>
                                </span>
                            </td>
                            <td><span class="cw-badge <?= e(badgeClass($inc['status'])) ?>"><?= e($inc['status']) ?></span></td>
                            <td><?= e($inc['created_at']) ?></td>
                            <td>
                                <a href="incidents/view.php?id=<?= urlencode((string)$inc['incident_id']) ?>" class="cw-btn cw-btn-primary cw-btn-sm">View</a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <p class="cw-empty">No incidents recorded in your scope yet.</p>
    <?php endif; ?>
</section>

<?php renderAppFooter(); ?>
