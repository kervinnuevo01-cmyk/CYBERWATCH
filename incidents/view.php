<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();

if (!isset($_GET["id"]) || !ctype_digit($_GET["id"])) {
    die("Invalid incident ID.");
}

$incidentId = (int) $_GET["id"];

$stmt = $pdo->prepare("
    SELECT
        i.*,
        d.department_name,
        reporter.full_name AS reporter_name,
        reporter.email AS reporter_email,
        reporter.username AS reporter_username,
        assignee.full_name AS assignee_name,
        assignee.email AS assignee_email
    FROM incidents i
    INNER JOIN users reporter ON i.user_id = reporter.user_id
    LEFT JOIN departments d ON i.department_id = d.department_id
    LEFT JOIN users assignee ON i.assigned_to = assignee.user_id
    WHERE i.incident_id = ?
    LIMIT 1
");
$stmt->execute([$incidentId]);
$incident = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$incident) {
    die("Incident report not found.");
}

$canViewAll = hasPermission("incidents.view_all");
$canInvestigateAll = hasPermission("incidents.investigate_all");
$canInvestigateAssigned = hasPermission("incidents.investigate_assigned");
$canViewOwn = hasPermission("incidents.view_own");
$userId = (int) currentUserId();

$isAssignedToMe = ((int)($incident["assigned_to"] ?? 0) === $userId);
$isReportedByMe = ((int)$incident["user_id"] === $userId);

$allowed = false;
if ($canViewAll || $canInvestigateAll) {
    $allowed = true;
} elseif ($canInvestigateAssigned && $isAssignedToMe) {
    $allowed = true;
} elseif ($canViewOwn && $isReportedByMe) {
    $allowed = true;
}

if (!$allowed) {
    logAudit(
        "UNAUTHORIZED_ACCESS",
        "Blocked unauthorized attempt to view incident #" . $incidentId . " (" . $incident["reference_number"] . ")"
    );
    http_response_code(403);
    exit("Access Denied: You do not have permission to view this incident.");
}

// Fetch complete investigation history
$histStmt = $pdo->prepare("
    SELECT
        iu.*,
        u.full_name AS actor_name,
        r.role_name AS actor_role
    FROM incident_updates iu
    LEFT JOIN users u ON iu.user_id = u.user_id
    LEFT JOIN roles r ON u.role_id = r.role_id
    WHERE iu.incident_id = ?
    ORDER BY iu.created_at DESC, iu.update_id DESC
");
$histStmt->execute([$incidentId]);
$history = $histStmt->fetchAll(PDO::FETCH_ASSOC);

$isClosed = ($incident["status"] === "Closed");

$canAssign = hasPermission("incidents.assign") || $canViewAll;
$canUpdateStatus = hasPermission("incidents.status.update_all") ||
    ((hasPermission("incidents.status.update_assigned") || $canInvestigateAssigned) && $isAssignedToMe);
$canUpdateRisk = $canInvestigateAll || ($canInvestigateAssigned && $isAssignedToMe);
$canChangeSeverity = hasPermission("incidents.severity.change") && ($canViewAll || $canInvestigateAll || $isAssignedToMe);
$canReopen = hasPermission("incidents.reopen");

$backUrl = $canViewAll ? "index.php" : ($canInvestigateAssigned ? "assigned.php" : "my-reports.php");
$backLabel = $canViewAll ? "Back to Incident Management" : ($canInvestigateAssigned ? "Back to Assigned Incidents" : "Back to My Reports");

renderAppHead("Incident " . $incident["reference_number"]);
renderAppHeader($canViewAll ? "incidents" : ($canInvestigateAssigned ? "assigned" : "my-reports"));
?>

<div class="cw-page-head">
    <div>
        <a href="<?= e($backUrl) ?>" class="cw-back-link">&larr; <?= e($backLabel) ?></a>
        <h1><code><?= e($incident["reference_number"]) ?></code> &mdash; <?= e($incident["title"]) ?></h1>
        <p>Submitted on <?= e($incident["created_at"]) ?> &bull; Last updated <?= e($incident["updated_at"]) ?></p>
    </div>

    <div class="cw-actions">
        <?php if (!$isClosed): ?>
            <?php if ($canAssign): ?>
                <a class="cw-btn cw-btn-outline" href="assign.php?id=<?= urlencode((string)$incidentId) ?>">Assign Analyst</a>
            <?php endif; ?>
            <?php if ($canUpdateStatus): ?>
                <a class="cw-btn cw-btn-primary" href="update-status.php?id=<?= urlencode((string)$incidentId) ?>">Update Status &amp; Findings</a>
            <?php endif; ?>
            <?php if ($canUpdateRisk): ?>
                <a class="cw-btn cw-btn-outline" href="update-risk.php?id=<?= urlencode((string)$incidentId) ?>">Update Risk</a>
            <?php endif; ?>
            <?php if ($canChangeSeverity): ?>
                <a class="cw-btn cw-btn-outline" href="update-severity.php?id=<?= urlencode((string)$incidentId) ?>">Update Severity</a>
            <?php endif; ?>
        <?php elseif ($canReopen): ?>
            <a class="cw-btn cw-btn-danger" href="reopen.php?id=<?= urlencode((string)$incidentId) ?>">Reopen Closed Incident</a>
        <?php endif; ?>
    </div>
</div>

<?php if ($isClosed): ?>
    <div class="cw-alert cw-alert-warning">
        <strong>Incident Closed &amp; Locked:</strong> This incident is closed and cannot be modified unless reopened by authorized personnel.
    </div>
<?php endif; ?>

<div class="cw-grid-2">
    <section class="cw-panel">
        <h2>Incident Details</h2>
        <dl class="cw-dl">
            <div>
                <dt>Reference Number</dt>
                <dd><code><?= e($incident["reference_number"]) ?></code></dd>
            </div>
            <div>
                <dt>Category</dt>
                <dd><?= e($incident["incident_type"]) ?></dd>
            </div>
            <div>
                <dt>Affected Department</dt>
                <dd><?= e($incident["department_name"] ?? "Not specified") ?></dd>
            </div>
            <div>
                <dt>Affected System / Asset</dt>
                <dd><?= e($incident["affected_system"] ?: "Not specified") ?></dd>
            </div>
            <div>
                <dt>Date &amp; Time Discovered</dt>
                <dd><?= e($incident["date_occurred"]) ?></dd>
            </div>
            <div>
                <dt>Reporter Information</dt>
                <dd><?= e($incident["reporter_name"]) ?> (<?= e($incident["reporter_email"]) ?>)</dd>
            </div>
            <div>
                <dt>Assigned Analyst</dt>
                <dd><?= $incident["assignee_name"] ? e($incident["assignee_name"]) . " (" . e($incident["assignee_email"]) . ")" : "Unassigned" ?></dd>
            </div>
            <div>
                <dt>Severity</dt>
                <dd><span class="cw-badge <?= e(badgeClass($incident["severity"])) ?>"><?= e($incident["severity"]) ?></span></dd>
            </div>
            <div>
                <dt>Current Status</dt>
                <dd><span class="cw-badge <?= e(badgeClass($incident["status"])) ?>"><?= e($incident["status"]) ?></span></dd>
            </div>
        </dl>

        <hr class="cw-divider">
        <h3>Incident Description</h3>
        <p class="cw-prose"><?= nl2br(e($incident["description"])) ?></p>
    </section>

    <section class="cw-panel">
        <h2>Risk Assessment Matrix</h2>
        <p class="cw-muted">Formula: Risk Score = Likelihood (1&ndash;5) &times; Impact (1&ndash;5)</p>

        <div class="cw-stat-grid cw-stat-grid-2" style="margin-top: 16px;">
            <div class="cw-stat-card">
                <span class="cw-stat-label">Likelihood</span>
                <strong class="cw-stat-val">
                    <?= $incident["likelihood"] !== null ? e($incident["likelihood"]) . " / 5" : "Not assessed" ?>
                </strong>
            </div>
            <div class="cw-stat-card">
                <span class="cw-stat-label">Impact</span>
                <strong class="cw-stat-val">
                    <?= $incident["impact"] !== null ? e($incident["impact"]) . " / 5" : "Not assessed" ?>
                </strong>
            </div>
            <div class="cw-stat-card">
                <span class="cw-stat-label">Risk Score</span>
                <strong class="cw-stat-val">
                    <?= $incident["risk_score"] !== null ? e($incident["risk_score"]) . " / 25" : "N/A" ?>
                </strong>
            </div>
            <div class="cw-stat-card">
                <span class="cw-stat-label">Risk Classification</span>
                <strong class="cw-stat-val">
                    <?php if ($incident["risk_level"]): ?>
                        <span class="cw-badge <?= e(badgeClass($incident["risk_level"])) ?>">
                            <?= e($incident["risk_level"]) ?>
                        </span>
                    <?php else: ?>
                        <span class="cw-badge badge-neutral">Not assessed</span>
                    <?php endif; ?>
                </strong>
            </div>
        </div>

        <div class="cw-legend-box" style="margin-top: 18px;">
            <strong>Rating Scale:</strong>
            1&ndash;4 Low &bull; 5&ndash;9 Medium &bull; 10&ndash;16 High &bull; 17&ndash;25 Critical (Auto-Critical)
        </div>
    </section>
</div>

<section class="cw-panel">
    <h2>Complete Incident Investigation History (<?= count($history) ?>)</h2>
    <p class="cw-muted">Every assignment, risk evaluation, severity update, investigation finding, response action, and status transition.</p>

    <?php if (count($history) > 0): ?>
        <div class="cw-timeline" style="margin-top: 18px;">
            <?php foreach ($history as $entry): ?>
                <article class="cw-timeline-item">
                    <div class="cw-timeline-head">
                        <div>
                            <span class="cw-badge <?= e(badgeClass($entry['new_status'] ?? 'reported')) ?>">
                                <?= e($entry['action_type']) ?>
                            </span>
                            <?php if ($entry['previous_status'] || $entry['new_status']): ?>
                                <span class="cw-timeline-transition">
                                    <?= e($entry['previous_status'] ?? 'New') ?> &rarr; <strong><?= e($entry['new_status'] ?? '') ?></strong>
                                </span>
                            <?php endif; ?>
                        </div>
                        <span class="cw-muted">
                            <?= e($entry['created_at']) ?> &bull;
                            By <?= e($entry['actor_name'] ?? 'System') ?>
                            <?= $entry['actor_role'] ? '(' . e($entry['actor_role']) . ')' : '' ?>
                        </span>
                    </div>

                    <?php if (!empty($entry['findings'])): ?>
                        <div class="cw-timeline-block">
                            <strong>Investigation Findings:</strong>
                            <p><?= nl2br(e($entry['findings'])) ?></p>
                        </div>
                    <?php endif; ?>

                    <?php if (!empty($entry['response_actions'])): ?>
                        <div class="cw-timeline-block">
                            <strong>Response Actions:</strong>
                            <p><?= nl2br(e($entry['response_actions'])) ?></p>
                        </div>
                    <?php endif; ?>

                    <?php if (!empty($entry['resolution_details'])): ?>
                        <div class="cw-timeline-block">
                            <strong>Resolution Details:</strong>
                            <p><?= nl2br(e($entry['resolution_details'])) ?></p>
                        </div>
                    <?php endif; ?>

                    <?php if (!empty($entry['notes'])): ?>
                        <div class="cw-timeline-block">
                            <strong>Notes:</strong>
                            <p><?= nl2br(e($entry['notes'])) ?></p>
                        </div>
                    <?php endif; ?>
                </article>
            <?php endforeach; ?>
        </div>
    <?php else: ?>
        <p class="cw-empty">No investigation updates recorded yet.</p>
    <?php endif; ?>
</section>

<?php renderAppFooter(); ?>
