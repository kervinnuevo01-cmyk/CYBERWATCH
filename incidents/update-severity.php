<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();
requirePermission("incidents.severity.change");

$error = "";
$success = "";
$allowedSeverities = getSeverityLevels();

if (!isset($_GET["id"]) || !ctype_digit($_GET["id"])) {
    die("Invalid incident ID.");
}

$incidentId = (int) $_GET["id"];

$stmt = $pdo->prepare("
    SELECT incident_id, reference_number, title, severity, risk_score, risk_level, status, assigned_to
    FROM incidents
    WHERE incident_id = ?
");
$stmt->execute([$incidentId]);
$incident = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$incident) {
    die("Incident not found.");
}

// Analysts without view_all/investigate_all can only change severity on assigned incidents
if (
    !hasPermission("incidents.view_all") &&
    !hasPermission("incidents.investigate_all") &&
    (int)($incident["assigned_to"] ?? 0) !== (int)currentUserId()
) {
    logAudit(
        "UNAUTHORIZED_ACCESS",
        "Blocked unauthorized severity change on unassigned incident #" . $incidentId
    );
    http_response_code(403);
    exit("Access Denied: You can only modify incidents assigned to you.");
}

$isClosed = ($incident["status"] === "Closed");
$isCriticalRisk = ((int)($incident["risk_score"] ?? 0) >= 17);
$token = generateCSRFToken();

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? "")) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token in incidents/update-severity.php for incident #" . $incidentId);
        $error = "Invalid security token. Please try again.";
    } elseif ($isClosed) {
        $error = "Closed incidents cannot be modified without authorized reopening.";
    } else {
        $newSeverity = $_POST["severity"] ?? "";
        $notes = trim($_POST["notes"] ?? "");

        if (!in_array($newSeverity, $allowedSeverities, true)) {
            $error = "Invalid severity selected.";
        } elseif ($isCriticalRisk && $newSeverity !== "Critical") {
            $error = "This incident has a Critical risk score (" . $incident["risk_score"] . "/25) and must remain Critical.";
        } else {
            $oldSeverity = $incident["severity"];

            try {
                $pdo->beginTransaction();

                $update = $pdo->prepare("
                    UPDATE incidents
                    SET severity = ?
                    WHERE incident_id = ?
                ");
                $update->execute([$newSeverity, $incidentId]);

                if ($oldSeverity !== $newSeverity) {
                    $historyNote = "Severity changed from " . $oldSeverity . " to " . $newSeverity . ".";
                    if ($notes !== "") {
                        $historyNote .= " Reason: " . $notes;
                    }

                    recordIncidentUpdate(
                        $pdo,
                        $incidentId,
                        (int)currentUserId(),
                        'Severity Change',
                        $incident['status'],
                        $incident['status'],
                        null,
                        null,
                        null,
                        $historyNote
                    );

                    logAudit(
                        "INCIDENT_SEVERITY_UPDATED",
                        "Incident " . $incident["reference_number"] . " (" . $incident["title"] . ")" .
                        " severity changed from " . $oldSeverity . " to " . $newSeverity
                    );
                }

                $pdo->commit();
                $success = "Incident severity updated successfully.";

                $stmt->execute([$incidentId]);
                $incident = $stmt->fetch(PDO::FETCH_ASSOC);

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                error_log($e->getMessage());
                $error = "Unable to update severity. Please try again.";
            }
        }
    }
}

renderAppHead("Update Incident Severity");
renderAppHeader(hasPermission("incidents.view_all") ? "incidents" : "assigned");
?>

<div class="cw-page-head">
    <div>
        <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-back-link">&larr; Back to Incident Details</a>
        <h1>Update Severity: <code><?= e($incident["reference_number"]) ?></code></h1>
        <p><?= e($incident["title"]) ?> &bull; Current Severity: <span class="cw-badge <?= e(badgeClass($incident["severity"])) ?>"><?= e($incident["severity"]) ?></span></p>
    </div>
</div>

<?php if ($error): ?>
    <div class="cw-alert cw-alert-error"><?= e($error) ?></div>
<?php endif; ?>

<?php if ($success): ?>
    <div class="cw-alert cw-alert-success"><?= e($success) ?></div>
<?php endif; ?>

<?php if ($isClosed): ?>
    <div class="cw-alert cw-alert-warning">
        This incident is <strong>Closed</strong> and cannot be modified unless reopened first.
    </div>
<?php elseif ($isCriticalRisk): ?>
    <div class="cw-alert cw-alert-warning">
        Note: Because the Risk Score is <strong><?= e($incident["risk_score"]) ?>/25</strong> (&ge; 17), this incident automatically requires <strong>Critical</strong> classification.
    </div>
<?php endif; ?>

<section class="cw-panel cw-panel-narrow">
    <form method="POST" data-validate="update-severity" novalidate>
        <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
        <input type="hidden" name="csrf_token" value="<?= e($token) ?>">

        <div class="cw-form-group">
            <label for="severity">Select New Severity *</label>
            <select name="severity" id="severity" required <?= $isClosed ? 'disabled' : '' ?>>
                <?php foreach ($allowedSeverities as $severity): ?>
                    <option value="<?= e($severity) ?>" <?= $incident["severity"] === $severity ? "selected" : "" ?>>
                        <?= e($severity) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="cw-form-group">
            <label for="notes">Justification / Notes</label>
            <textarea name="notes" id="notes" rows="3" placeholder="Explain why the severity level is being changed..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-actions">
            <button type="submit" class="cw-btn cw-btn-primary" <?= $isClosed ? 'disabled' : '' ?>>Update Severity</button>
            <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-btn cw-btn-outline">Cancel</a>
        </div>
    </form>
</section>

<?php renderAppFooter(); ?>
