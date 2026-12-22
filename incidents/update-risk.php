<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();

$incidentId = $_GET["id"] ?? "";
if (!ctype_digit((string)$incidentId)) {
    die("Invalid incident ID.");
}
$incidentId = (int)$incidentId;

$stmt = $pdo->prepare("
    SELECT *
    FROM incidents
    WHERE incident_id = ?
    LIMIT 1
");
$stmt->execute([$incidentId]);
$incident = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$incident) {
    die("Incident not found.");
}

$canInvestigateAll = hasPermission("incidents.investigate_all");
$canInvestigateAssigned = hasPermission("incidents.investigate_assigned");
$userId = (int) currentUserId();

$allowed = $canInvestigateAll ||
    ($canInvestigateAssigned && (int)$incident["assigned_to"] === $userId);

if (!$allowed) {
    logAudit(
        "UNAUTHORIZED_ACCESS",
        "Blocked unauthorized risk assessment attempt on incident #" . $incidentId . " (" . $incident["reference_number"] . ")"
    );
    http_response_code(403);
    exit("Access Denied: Only authorized investigators can update risk assessments.");
}

$isClosed = ($incident["status"] === "Closed");
$message = "";
$error = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? "")) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token in incidents/update-risk.php for incident #" . $incidentId);
        $error = "Invalid security token. Please refresh the page.";
    } elseif ($isClosed) {
        $error = "Closed incidents cannot be modified without authorized reopening.";
    } else {

        $likelihood = filter_var($_POST["likelihood"] ?? null, FILTER_VALIDATE_INT);
        $impact = filter_var($_POST["impact"] ?? null, FILTER_VALIDATE_INT);
        $notes = trim($_POST["notes"] ?? "");

        if (
            $likelihood === false ||
            $impact === false ||
            $likelihood < 1 || $likelihood > 5 ||
            $impact < 1 || $impact > 5
        ) {
            $error = "Please select valid likelihood and impact ratings (1 to 5).";
        } else {

            try {
                $pdo->beginTransaction();

                $risk = calculateRiskAssessment($likelihood, $impact);
                $newSeverity = $risk['is_critical'] ? 'Critical' : $incident['severity'];

                $update = $pdo->prepare("
                    UPDATE incidents
                    SET likelihood = ?,
                        impact = ?,
                        risk_score = ?,
                        risk_level = ?,
                        severity = ?
                    WHERE incident_id = ?
                ");
                $update->execute([
                    $likelihood,
                    $impact,
                    $risk['score'],
                    $risk['level'],
                    $newSeverity,
                    $incidentId
                ]);

                $historyNote = "Updated Risk Assessment: Likelihood " . $likelihood . "/5 × Impact " . $impact . "/5 = " .
                    $risk['score'] . "/25 (" . $risk['level'] . ").";

                if ($risk['is_critical'] && $incident['severity'] !== 'Critical') {
                    $historyNote .= " Severity automatically elevated to Critical.";
                }
                if ($notes !== "") {
                    $historyNote .= " Notes: " . $notes;
                }

                recordIncidentUpdate(
                    $pdo,
                    $incidentId,
                    $userId,
                    'Risk Assessment',
                    $incident['status'],
                    $incident['status'],
                    null,
                    null,
                    null,
                    $historyNote
                );

                $pdo->commit();

                logAudit(
                    "RISK_ASSESSMENT_UPDATED",
                    "Updated risk assessment for incident " . $incident["reference_number"] .
                    " | Score: " . $risk['score'] . "/25 | Classification: " . $risk['level'] .
                    ($risk['is_critical'] ? " | Severity: Critical" : "")
                );

                $stmt->execute([$incidentId]);
                $incident = $stmt->fetch(PDO::FETCH_ASSOC);

                $message = "Risk assessment updated successfully!";

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                error_log($e->getMessage());
                $error = "Unable to update risk assessment. Please try again.";
            }
        }
    }
}

$token = generateCSRFToken();

renderAppHead("Update Risk Assessment");
renderAppHeader($canInvestigateAll ? "incidents" : "assigned");
?>

<div class="cw-page-head">
    <div>
        <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-back-link">&larr; Back to Incident Details</a>
        <h1>Risk Assessment: <code><?= e($incident["reference_number"]) ?></code></h1>
        <p><?= e($incident["title"]) ?></p>
    </div>
</div>

<?php if ($message): ?>
    <div class="cw-alert cw-alert-success"><?= e($message) ?></div>
<?php endif; ?>

<?php if ($error): ?>
    <div class="cw-alert cw-alert-error"><?= e($error) ?></div>
<?php endif; ?>

<?php if ($isClosed): ?>
    <div class="cw-alert cw-alert-warning">
        This incident is <strong>Closed</strong> and cannot be modified unless reopened first.
    </div>
<?php endif; ?>

<section class="cw-panel cw-panel-narrow">
    <div class="cw-stat-grid cw-stat-grid-2" style="margin-bottom: 20px;">
        <div class="cw-stat-card">
            <span class="cw-stat-label">Current Risk Score</span>
            <strong class="cw-stat-val">
                <?= $incident["risk_score"] !== null ? e($incident["risk_score"]) . " / 25" : "Not calculated" ?>
            </strong>
        </div>
        <div class="cw-stat-card">
            <span class="cw-stat-label">Current Classification</span>
            <strong class="cw-stat-val">
                <span class="cw-badge <?= e(badgeClass($incident["risk_level"] ?? 'neutral')) ?>">
                    <?= e($incident["risk_level"] ?? "Not assessed") ?>
                </span>
            </strong>
        </div>
    </div>

    <form method="POST" data-validate="update-risk" novalidate>
        <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
        <input type="hidden" name="csrf_token" value="<?= e($token) ?>">

        <div class="cw-form-row">
            <div class="cw-form-group">
                <label for="likelihood">Likelihood (1&ndash;5) *</label>
                <select id="likelihood" name="likelihood" data-risk-input required <?= $isClosed ? 'disabled' : '' ?>>
                    <option value="">Select likelihood</option>
                    <?php
                    $lLabels = [1 => '1 - Rare', 2 => '2 - Unlikely', 3 => '3 - Possible', 4 => '4 - Likely', 5 => '5 - Almost Certain'];
                    foreach ($lLabels as $i => $lbl):
                    ?>
                        <option value="<?= $i ?>" <?= (int)$incident["likelihood"] === $i ? "selected" : "" ?>><?= e($lbl) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="cw-form-group">
                <label for="impact">Impact (1&ndash;5) *</label>
                <select id="impact" name="impact" data-risk-input required <?= $isClosed ? 'disabled' : '' ?>>
                    <option value="">Select impact</option>
                    <?php
                    $iLabels = [1 => '1 - Insignificant', 2 => '2 - Minor', 3 => '3 - Moderate', 4 => '4 - Major', 5 => '5 - Severe'];
                    foreach ($iLabels as $i => $lbl):
                    ?>
                        <option value="<?= $i ?>" <?= (int)$incident["impact"] === $i ? "selected" : "" ?>><?= e($lbl) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>

        <div class="cw-risk-preview" id="riskPreviewBox">
            Estimated Risk Score: <strong id="riskScoreOutput">--</strong> / 25 &bull;
            Classification: <span id="riskLevelOutput" class="cw-badge badge-neutral">Not selected</span>
        </div>

        <div class="cw-form-group" style="margin-top: 14px;">
            <label for="notes">Assessment Justification</label>
            <textarea id="notes" name="notes" rows="3" placeholder="Optional rationale for updated likelihood/impact ratings..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-actions">
            <button type="submit" class="cw-btn cw-btn-primary" <?= $isClosed ? 'disabled' : '' ?>>Update Risk Assessment</button>
            <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-btn cw-btn-outline">Cancel</a>
        </div>
    </form>
</section>

<?php renderAppFooter(); ?>
