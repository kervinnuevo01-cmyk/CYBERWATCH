<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();

if (!isset($_GET["id"]) || !ctype_digit($_GET["id"])) {
    die("Invalid incident ID.");
}

$incidentId = (int) $_GET["id"];

$stmt = $pdo->prepare("
    SELECT incident_id, reference_number, title, status, assigned_to
    FROM incidents
    WHERE incident_id = ?
");
$stmt->execute([$incidentId]);
$incident = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$incident) {
    die("Incident not found.");
}

$userId = (int) currentUserId();
$canUpdateAll = hasPermission("incidents.status.update_all") || hasPermission("incidents.investigate_all");
$canUpdateAssigned = hasPermission("incidents.status.update_assigned") || hasPermission("incidents.investigate_assigned");
$isAssignedToMe = ((int)($incident["assigned_to"] ?? 0) === $userId);

if (!$canUpdateAll && !($canUpdateAssigned && $isAssignedToMe)) {
    logAudit(
        "UNAUTHORIZED_ACCESS",
        "Blocked unauthorized attempt to update status for incident #" . $incidentId . " (" . $incident["reference_number"] . ")"
    );
    http_response_code(403);
    exit("Access Denied: You do not have permission to update this incident's status.");
}

$allowedStatuses = getIncidentStatuses();
$isClosed = ($incident["status"] === "Closed");

$error = "";
$success = "";
$token = generateCSRFToken();

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? "")) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token in incidents/update-status.php for incident #" . $incidentId);
        $error = "Invalid security token. Please try again.";
    } elseif ($isClosed) {
        $error = "Closed incidents cannot be modified without authorized reopening.";
    } else {
        $newStatus = $_POST["status"] ?? "";
        $findings = trim($_POST["findings"] ?? "");
        $responseActions = trim($_POST["response_actions"] ?? "");
        $resolutionDetails = trim($_POST["resolution_details"] ?? "");
        $notes = trim($_POST["notes"] ?? "");

        if (!in_array($newStatus, $allowedStatuses, true)) {
            $error = "Invalid status selected.";
        } elseif ($findings === "" && $responseActions === "" && $resolutionDetails === "" && $notes === "") {
            $error = "Please record investigation findings, response actions, resolution details, or update notes.";
        } elseif (($newStatus === "Recovery" || $newStatus === "Closed") && $resolutionDetails === "") {
            $error = "Resolution details are required when moving an incident to Recovery or Closed.";
        } else {

            $oldStatus = $incident["status"];

            try {
                $pdo->beginTransaction();

                $update = $pdo->prepare("
                    UPDATE incidents
                    SET status = ?
                    WHERE incident_id = ?
                ");
                $update->execute([$newStatus, $incidentId]);

                $actionType = ($newStatus === "Closed")
                    ? "Closed"
                    : (($oldStatus !== $newStatus) ? "Status Update" : "Investigation Note");

                recordIncidentUpdate(
                    $pdo,
                    $incidentId,
                    $userId,
                    $actionType,
                    $oldStatus,
                    $newStatus,
                    $findings !== "" ? $findings : null,
                    $responseActions !== "" ? $responseActions : null,
                    $resolutionDetails !== "" ? $resolutionDetails : null,
                    $notes !== "" ? $notes : null
                );

                $pdo->commit();

                $auditAction = ($newStatus === "Closed") ? "INCIDENT_CLOSED" : "INCIDENT_STATUS_UPDATED";
                logAudit(
                    $auditAction,
                    "Incident " . $incident["reference_number"] . " (" . $incident["title"] . ")" .
                    " status: " . $oldStatus . " -> " . $newStatus
                );

                $success = "Investigation update and status saved successfully.";

                $stmt->execute([$incidentId]);
                $incident = $stmt->fetch(PDO::FETCH_ASSOC);
                $isClosed = ($incident["status"] === "Closed");

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                error_log($e->getMessage());
                $error = "Unable to update incident investigation. Please try again.";
            }
        }
    }
}

renderAppHead("Update Investigation & Status");
renderAppHeader($canUpdateAll ? "incidents" : "assigned");
?>

<div class="cw-page-head">
    <div>
        <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-back-link">&larr; Back to Incident Details</a>
        <h1>Investigation &amp; Status Update: <code><?= e($incident["reference_number"]) ?></code></h1>
        <p><?= e($incident["title"]) ?> &bull; Current Status: <span class="cw-badge <?= e(badgeClass($incident["status"])) ?>"><?= e($incident["status"]) ?></span></p>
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
        This incident is <strong>Closed</strong> and locked from further modifications.
        <?php if (hasPermission("incidents.reopen")): ?>
            <a href="reopen.php?id=<?= urlencode((string)$incidentId) ?>">Reopen Incident</a>
        <?php endif; ?>
    </div>
<?php endif; ?>

<section class="cw-panel cw-panel-narrow">
    <form method="POST" data-validate="update-status" novalidate>
        <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
        <input type="hidden" name="csrf_token" value="<?= e($token) ?>">

        <div class="cw-form-group">
            <label for="status">Incident Response Stage / Status *</label>
            <select name="status" id="status" required <?= $isClosed ? 'disabled' : '' ?>>
                <?php foreach ($allowedStatuses as $status): ?>
                    <option value="<?= e($status) ?>" <?= $incident["status"] === $status ? "selected" : "" ?>>
                        <?= e($status) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="cw-form-group">
            <label for="findings">Investigation Findings</label>
            <textarea name="findings" id="findings" rows="3" placeholder="Root cause, affected accounts, IOCs, log evidence..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-form-group">
            <label for="response_actions">Response Actions Taken</label>
            <textarea name="response_actions" id="response_actions" rows="3" placeholder="Isolation, password resets, firewall blocks, malware removal..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-form-group">
            <label for="resolution_details">Resolution Details (Required for Recovery / Closed)</label>
            <textarea name="resolution_details" id="resolution_details" rows="3" placeholder="Verification of clean state, system restoration, lessons learned..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-form-group">
            <label for="notes">Additional Notes</label>
            <textarea name="notes" id="notes" rows="2" placeholder="Optional handover or coordination notes..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-actions">
            <button type="submit" class="cw-btn cw-btn-primary" <?= $isClosed ? 'disabled' : '' ?>>Save Investigation Update</button>
            <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-btn cw-btn-outline">Cancel</a>
        </div>
    </form>
</section>

<?php renderAppFooter(); ?>
