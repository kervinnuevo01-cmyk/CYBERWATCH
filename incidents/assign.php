<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requireLogin();
if (!hasPermission("incidents.assign") && !hasPermission("incidents.view_all")) {
    logAudit("UNAUTHORIZED_ACCESS", "Blocked unauthorized access to incidents/assign.php");
    http_response_code(403);
    exit("Access Denied: You do not have permission to assign incidents.");
}

$token = generateCSRFToken();
$message = "";
$error = "";

if (!isset($_GET["id"]) || !ctype_digit($_GET["id"])) {
    die("Invalid incident ID.");
}

$incidentId = (int) $_GET["id"];

$stmt = $pdo->prepare("
    SELECT incident_id, reference_number, title, assigned_to, status
    FROM incidents
    WHERE incident_id = ?
");
$stmt->execute([$incidentId]);
$incident = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$incident) {
    die("Incident not found.");
}

$isClosed = ($incident["status"] === "Closed");

// Active Security Analysts and Incident Response Officers
$stmt = $pdo->query("
    SELECT u.user_id, u.full_name, u.username, r.role_name
    FROM users u
    INNER JOIN roles r ON u.role_id = r.role_id
    WHERE u.account_status = 'Active'
    AND r.role_name IN ('Security Analyst', 'Incident Response Officer')
    ORDER BY u.full_name ASC
");
$assignees = $stmt->fetchAll(PDO::FETCH_ASSOC);

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? "")) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token in incidents/assign.php for incident #" . $incidentId);
        $error = "Invalid security token. Please refresh the page.";
    } elseif ($isClosed) {
        $error = "Closed incidents cannot be modified without authorized reopening.";
    } else {

        $assignedTo = filter_input(INPUT_POST, "assigned_to", FILTER_VALIDATE_INT);
        $notes = trim($_POST["notes"] ?? "");

        if (!$assignedTo) {
            $error = "Please select an assignee.";
        } else {

            $assignedName = null;
            foreach ($assignees as $person) {
                if ((int)$person["user_id"] === $assignedTo) {
                    $assignedName = $person["full_name"] . " (" . $person["role_name"] . ")";
                    break;
                }
            }

            if ($assignedName === null) {
                $error = "Invalid assignee selected.";
            } else {

                try {
                    $pdo->beginTransaction();

                    $update = $pdo->prepare("
                        UPDATE incidents
                        SET assigned_to = ?
                        WHERE incident_id = ?
                    ");
                    $update->execute([$assignedTo, $incidentId]);

                    $updateNote = "Assigned to " . $assignedName . ".";
                    if ($notes !== "") {
                        $updateNote .= " Instructions: " . $notes;
                    }

                    recordIncidentUpdate(
                        $pdo,
                        $incidentId,
                        (int)currentUserId(),
                        'Assigned',
                        $incident['status'],
                        $incident['status'],
                        null,
                        null,
                        null,
                        $updateNote
                    );

                    $pdo->commit();

                    logAudit(
                        "INCIDENT_ASSIGNED",
                        "Assigned incident " . $incident["reference_number"] .
                        " (" . $incident["title"] . ") to " . $assignedName
                    );

                    $message = "Incident successfully assigned to " . $assignedName . ".";

                    $stmt = $pdo->prepare("
                        SELECT incident_id, reference_number, title, assigned_to, status
                        FROM incidents
                        WHERE incident_id = ?
                    ");
                    $stmt->execute([$incidentId]);
                    $incident = $stmt->fetch(PDO::FETCH_ASSOC);

                } catch (Throwable $e) {
                    if ($pdo->inTransaction()) {
                        $pdo->rollBack();
                    }
                    error_log($e->getMessage());
                    $error = "Unable to assign incident. Please try again.";
                }
            }
        }
    }
}

renderAppHead("Assign Incident");
renderAppHeader("incidents");
?>

<div class="cw-page-head">
    <div>
        <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-back-link">&larr; Back to Incident Details</a>
        <h1>Assign Incident: <code><?= e($incident["reference_number"]) ?></code></h1>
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
        This incident is <strong>Closed</strong> and cannot be reassigned unless reopened first.
    </div>
<?php endif; ?>

<section class="cw-panel cw-panel-narrow">
    <form method="POST" data-validate="assign-incident" novalidate>
        <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
        <input type="hidden" name="csrf_token" value="<?= e($token) ?>">

        <div class="cw-form-group">
            <label for="assigned_to">Select Security Analyst / Incident Response Officer *</label>
            <select name="assigned_to" id="assigned_to" required <?= $isClosed ? 'disabled' : '' ?>>
                <option value="">-- Choose Personnel --</option>
                <?php foreach ($assignees as $person): ?>
                    <option value="<?= (int)$person["user_id"] ?>" <?= ((int)$incident["assigned_to"] === (int)$person["user_id"]) ? "selected" : "" ?>>
                        <?= e($person["full_name"]) ?> (<?= e($person["role_name"]) ?>)
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="cw-form-group">
            <label for="notes">Assignment Notes / Instructions</label>
            <textarea id="notes" name="notes" rows="3" placeholder="Optional triage instructions for the assigned analyst..." <?= $isClosed ? 'disabled' : '' ?>></textarea>
        </div>

        <div class="cw-actions">
            <button type="submit" class="cw-btn cw-btn-primary" <?= $isClosed ? 'disabled' : '' ?>>Assign Incident</button>
            <a href="view.php?id=<?= urlencode((string)$incidentId) ?>" class="cw-btn cw-btn-outline">Cancel</a>
        </div>
    </form>
</section>

<?php renderAppFooter(); ?>
