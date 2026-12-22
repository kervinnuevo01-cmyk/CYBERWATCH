<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/helpers.php";

requirePermission("incidents.investigate_assigned");

$userId = currentUserId();

$sql = "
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
        reporter.full_name AS reporter_name
    FROM incidents i
    INNER JOIN users reporter ON i.user_id = reporter.user_id
    LEFT JOIN departments d ON i.department_id = d.department_id
    WHERE i.assigned_to = ?
    ORDER BY i.created_at DESC, i.incident_id DESC
";

$stmt = $pdo->prepare($sql);
$stmt->execute([$userId]);
$incidents = $stmt->fetchAll();

$canUpdateStatus = hasPermission("incidents.status.update_assigned") || hasPermission("incidents.status.update_all");
$canChangeSeverity = hasPermission("incidents.severity.change");

renderAppHead("My Assigned Incidents");
renderAppHeader("assigned");
?>

<div class="cw-page-head">
    <div>
        <h1>My Assigned Incidents</h1>
        <p>Investigate, assess risk, and record response actions for incidents assigned to you.</p>
    </div>
</div>

<section class="cw-panel">
    <?php if (count($incidents) > 0): ?>
        <div class="cw-table-wrap">
            <table class="cw-table">
                <thead>
                    <tr>
                        <th>Ref #</th>
                        <th>Title</th>
                        <th>Category</th>
                        <th>Department</th>
                        <th>Reporter</th>
                        <th>Severity</th>
                        <th>Risk</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($incidents as $incident): ?>
                        <?php $isClosed = ($incident['status'] === 'Closed'); ?>
                        <tr>
                            <td><code><?= e($incident['reference_number']) ?></code></td>
                            <td><?= e($incident['title']) ?></td>
                            <td><?= e($incident['incident_type']) ?></td>
                            <td><?= e($incident['department_name'] ?? 'N/A') ?></td>
                            <td><?= e($incident['reporter_name']) ?></td>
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
                                <div class="cw-table-actions">
                                    <a class="cw-btn cw-btn-primary cw-btn-sm" href="view.php?id=<?= urlencode((string)$incident['incident_id']) ?>">View</a>
                                    <?php if (!$isClosed): ?>
                                        <?php if ($canUpdateStatus): ?>
                                            <a class="cw-btn cw-btn-outline cw-btn-sm" href="update-status.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Investigate / Status</a>
                                        <?php endif; ?>
                                        <a class="cw-btn cw-btn-outline cw-btn-sm" href="update-risk.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Risk</a>
                                        <?php if ($canChangeSeverity): ?>
                                            <a class="cw-btn cw-btn-outline cw-btn-sm" href="update-severity.php?id=<?= urlencode((string)$incident['incident_id']) ?>">Severity</a>
                                        <?php endif; ?>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <p class="cw-empty">You currently have no incidents assigned to you.</p>
    <?php endif; ?>
</section>

<?php renderAppFooter(); ?>
