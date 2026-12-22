<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();
requirePermission("incidents.reopen");

if (!isset($_GET["id"]) || !ctype_digit($_GET["id"])) {
    die("Invalid incident ID.");
}

$incidentId = (int) $_GET["id"];

$stmt = $pdo->prepare("
    SELECT incident_id, reference_number, title, status
    FROM incidents
    WHERE incident_id = ?
");
$stmt->execute([$incidentId]);
$incident = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$incident) {
    die("Incident not found.");
}

$error = "";
$success = "";
$token = generateCSRFToken();

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? "")) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token in incidents/reopen.php for incident #" . $incidentId);
        $error = "Invalid security token. Please try again.";
    } elseif ($incident["status"] !== "Closed") {
        $error = "Only Closed incidents can be reopened.";
    } else {
        $reason = trim($_POST["reason"] ?? "");

        if ($reason === "") {
            $error = "Please provide an official justification for reopening this closed incident.";
        } else {
            try {
                $pdo->beginTransaction();

                $update = $pdo->prepare("
                    UPDATE incidents
                    SET status = 'Under Investigation'
                    WHERE incident_id = ?
                ");
                $update->execute([$incidentId]);

                recordIncidentUpdate(
                    $pdo,
                    $incidentId,
                    (int)currentUserId(),
                    'Reopened',
                    'Closed',
                    'Under Investigation',
                    null,
                    null,
                    null,
                    "Authorized reopening reason: " . $reason
                );

                $pdo->commit();

                logAudit(
                    "INCIDENT_REOPENED",
                    "Reopened closed incident " . $incident["reference_number"] . " (" . $incident["title"] . "). Reason: " . $reason
                );

                header("Location: view.php?id=" . $incidentId);
                exit;

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                error_log($e->getMessage());
                $error = "Unable to reopen incident. Please try again.";
            }
        }
    }
}

renderAppHead("Reopen Closed Incident");
renderAppHeader("incidents");
?>

<div class="cw-page-head">
    <div>
        <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-back-link">&larr; Back to Incident Details</a>
        <h1>Reopen Closed Incident: <code><?= e($incident["reference_number"]) ?></code></h1>
        <p><?= e($incident["title"]) ?> &bull; Current Status: <span class="cw-badge <?= e(badgeClass($incident["status"])) ?>"><?= e($incident["status"]) ?></span></p>
    </div>
</div>

<?php if ($error): ?>
    <div class="cw-alert cw-alert-error"><?= e($error) ?></div>
<?php endif; ?>

<?php if ($incident["status"] !== "Closed"): ?>
    <div class="cw-alert cw-alert-warning">
        This incident is not currently closed (Status: <?= e($incident["status"]) ?>).
    </div>
<?php endif; ?>

<section class="cw-panel cw-panel-narrow">
    <form method="POST" data-validate="reopen-incident" novalidate>
        <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
        <input type="hidden" name="csrf_token" value="<?= e($token) ?>">

        <div class="cw-form-group">
            <label for="reason">Justification for Reopening *</label>
            <textarea id="reason" name="reason" rows="4" placeholder="Explain new evidence, recurring threat activity, or why investigation must resume..." required <?= $incident["status"] !== "Closed" ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-actions">
            <button type="submit" class="cw-btn cw-btn-danger" <?= $incident["status"] !== "Closed" ? 'disabled' : '' ?>>Confirm Reopen &amp; Resume Investigation</button>
            <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-btn cw-btn-outline">Cancel</a>
        </div>
    </form>
</section>

<?php renderAppFooter(); ?>
