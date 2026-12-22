<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/helpers.php";

requirePermission("incidents.view_own");

$userId = currentUserId();

try {
    $stmt = $pdo->prepare("
        SELECT
            i.incident_id,
            i.reference_number,
            i.title,
            i.incident_type,
            i.affected_system,
            i.date_occurred,
            i.severity,
            i.risk_score,
            i.risk_level,
            i.status,
            i.created_at,
            d.department_name,
            assignee.full_name AS assignee_name
        FROM incidents i
        LEFT JOIN departments d ON i.department_id = d.department_id
        LEFT JOIN users assignee ON i.assigned_to = assignee.user_id
        WHERE i.user_id = ?
        ORDER BY i.created_at DESC, i.incident_id DESC
    ");

    $stmt->execute([$userId]);
    $incidents = $stmt->fetchAll();

} catch (PDOException $e) {
    error_log($e->getMessage());
    die("Unable to retrieve incident reports. Please check the database.");
}

renderAppHead("My Incident Reports");
renderAppHeader("my-reports");
?>

<div class="cw-page-head">
    <div>
        <h1>My Incident Reports</h1>
        <p>Track the status and investigation progress of cybersecurity incidents you submitted.</p>
    </div>
    <?php if (hasPermission('incidents.submit')): ?>
        <a href="submit.php" class="cw-btn cw-btn-primary">+ Submit New Report</a>
    <?php endif; ?>
</div>

<section class="cw-panel">
    <?php if (count($incidents) > 0): ?>
        <div class="cw-table-wrap">
            <table class="cw-table">
                <thead>
                    <tr>
                        <th>Ref #</th>
                        <th>Incident Title</th>
                        <th>Category</th>
                        <th>Department</th>
                        <th>Date Discovered</th>
                        <th>Assigned Analyst</th>
                        <th>Severity</th>
                        <th>Risk Level</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($incidents as $incident): ?>
                        <tr>
                            <td><code><?= e($incident['reference_number']) ?></code></td>
                            <td><?= e($incident['title']) ?></td>
                            <td><?= e($incident['incident_type']) ?></td>
                            <td><?= e($incident['department_name'] ?? 'N/A') ?></td>
                            <td><?= e($incident['date_occurred']) ?></td>
                            <td><?= e($incident['assignee_name'] ?? 'Pending Assignment') ?></td>
                            <td>
                                <span class="cw-badge <?= e(badgeClass($incident['severity'])) ?>">
                                    <?= e($incident['severity']) ?>
                                </span>
                            </td>
                            <td>
                                <?php if ($incident['risk_level']): ?>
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
                                <a class="cw-btn cw-btn-primary cw-btn-sm" href="view.php?id=<?= urlencode((string)$incident['incident_id']) ?>">
                                    View History
                                </a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <p class="cw-empty">You have not submitted any incident reports yet.</p>
    <?php endif; ?>
</section>

<?php renderAppFooter(); ?>
