<?php

require_once __DIR__ . "/../includes/permissions.php";
require_once __DIR__ . "/../includes/csrf.php";
require_once __DIR__ . "/../includes/helpers.php";

requirePermission("incidents.submit");

$message = "";
$error = "";
$fieldErrors = [];

$categories = getIncidentCategories();
$departments = $pdo->query("SELECT department_id, department_name FROM departments ORDER BY department_name ASC")->fetchAll();

$formData = [
    'title' => '',
    'incident_type' => '',
    'description' => '',
    'affected_system' => '',
    'department_id' => $_SESSION['department_id'] ?? '',
    'date_occurred' => '',
    'likelihood' => '',
    'impact' => ''
];

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (!verifyCSRFToken($_POST["csrf_token"] ?? "")) {
        logAudit("CSRF_VALIDATION_FAILED", "Invalid CSRF token on incident submission.");
        $error = "Invalid security token. Please refresh the page.";
    } else {

        $formData['title'] = trim($_POST["title"] ?? "");
        $formData['incident_type'] = trim($_POST["incident_type"] ?? "");
        $formData['description'] = trim($_POST["description"] ?? "");
        $formData['affected_system'] = trim($_POST["affected_system"] ?? "");
        $formData['department_id'] = trim((string)($_POST["department_id"] ?? ""));
        $formData['date_occurred'] = trim($_POST["date_occurred"] ?? "");
        $formData['likelihood'] = $_POST["likelihood"] ?? "";
        $formData['impact'] = $_POST["impact"] ?? "";

        $likelihood = filter_var($formData['likelihood'], FILTER_VALIDATE_INT);
        $impact = filter_var($formData['impact'], FILTER_VALIDATE_INT);
        $departmentId = filter_var($formData['department_id'], FILTER_VALIDATE_INT);

        if ($formData['title'] === "") {
            $fieldErrors['title'] = "Incident title is required.";
        } elseif (strlen($formData['title']) > 150) {
            $fieldErrors['title'] = "Incident title must not exceed 150 characters.";
        }

        if ($formData['incident_type'] === "") {
            $fieldErrors['incident_type'] = "Please select an incident category.";
        } elseif (!in_array($formData['incident_type'], $categories, true)) {
            $fieldErrors['incident_type'] = "Invalid incident category selected.";
        }

        if (!$departmentId) {
            $fieldErrors['department_id'] = "Please select the affected department.";
        } else {
            $deptCheck = $pdo->prepare("SELECT department_id FROM departments WHERE department_id = ?");
            $deptCheck->execute([$departmentId]);
            if (!$deptCheck->fetch()) {
                $fieldErrors['department_id'] = "Invalid affected department selected.";
            }
        }

        if (strlen($formData['affected_system']) > 150) {
            $fieldErrors['affected_system'] = "Affected system must not exceed 150 characters.";
        }

        $dateOccurred = "";
        if ($formData['date_occurred'] === "") {
            $fieldErrors['date_occurred'] = "Date and time discovered is required.";
        } else {
            $dateOccurred = str_replace("T", " ", $formData['date_occurred']);
            if (strlen($dateOccurred) === 16) {
                $dateOccurred .= ":00";
            }
            if (!DateTime::createFromFormat('Y-m-d H:i:s', $dateOccurred)) {
                $fieldErrors['date_occurred'] = "Please enter a valid date and time.";
            }
        }

        if ($formData['description'] === "") {
            $fieldErrors['description'] = "Incident description is required.";
        }

        if ($likelihood === false || $likelihood < 1 || $likelihood > 5) {
            $fieldErrors['likelihood'] = "Please select a likelihood rating (1 to 5).";
        }

        if ($impact === false || $impact < 1 || $impact > 5) {
            $fieldErrors['impact'] = "Please select an impact rating (1 to 5).";
        }

        if (!empty($fieldErrors)) {
            $error = "Please complete all highlighted required fields before submitting.";
        } else {
            try {
                $pdo->beginTransaction();

                $risk = calculateRiskAssessment($likelihood, $impact);
                $initialSeverity = $risk['level'];

                $tempRef = "TEMP-" . bin2hex(random_bytes(8));

                $stmt = $pdo->prepare("
                    INSERT INTO incidents
                    (
                        reference_number,
                        user_id,
                        title,
                        description,
                        incident_type,
                        affected_system,
                        department_id,
                        date_occurred,
                        severity,
                        likelihood,
                        impact,
                        risk_score,
                        risk_level,
                        status
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Reported')
                ");

                $stmt->execute([
                    $tempRef,
                    currentUserId(),
                    $formData['title'],
                    $formData['description'],
                    $formData['incident_type'],
                    $formData['affected_system'],
                    $departmentId,
                    $dateOccurred,
                    $initialSeverity,
                    $likelihood,
                    $impact,
                    $risk['score'],
                    $risk['level']
                ]);

                $incidentId = (int)$pdo->lastInsertId();
                $refNumber = sprintf("CW-%s-%04d", date("Y"), $incidentId);

                $refUpdate = $pdo->prepare("UPDATE incidents SET reference_number = ? WHERE incident_id = ?");
                $refUpdate->execute([$refNumber, $incidentId]);

                recordIncidentUpdate(
                    $pdo,
                    $incidentId,
                    (int)currentUserId(),
                    'Submitted',
                    null,
                    'Reported',
                    null,
                    null,
                    null,
                    "Incident reported with Reference Number " . $refNumber .
                    ". Initial Risk Score: " . $risk['score'] . "/25 (" . $risk['level'] . ")."
                );

                $pdo->commit();

                logAudit(
                    "INCIDENT_SUBMITTED",
                    "Submitted incident " . $refNumber . " (" . $formData['title'] . ")" .
                    " | Category: " . $formData['incident_type'] .
                    " | Risk Score: " . $risk['score'] .
                    " | Risk Level: " . $risk['level']
                );

                $message = "Incident report submitted successfully! Reference Number: " . $refNumber;

                $formData = [
                    'title' => '',
                    'incident_type' => '',
                    'description' => '',
                    'affected_system' => '',
                    'department_id' => $_SESSION['department_id'] ?? '',
                    'date_occurred' => '',
                    'likelihood' => '',
                    'impact' => ''
                ];

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                error_log($e->getMessage());
                $error = "Unable to submit the incident report. Please try again.";
            }
        }
    }
}

$token = generateCSRFToken();

renderAppHead("Submit Incident Report");
renderAppHeader("submit");
?>

<div class="cw-center-wrap">
    <div class="cw-center-card">
        <div class="cw-page-head">
            <div>
                <h1>Report Cybersecurity Incident</h1>
                <p>Submit threat, vulnerability, or suspicious activity details to the Information Security team.</p>
            </div>
        </div>

        <?php if ($message): ?>
            <div class="cw-alert cw-alert-success">
                <?= e($message) ?>
                <?php if (hasPermission('incidents.view_own')): ?>
                    &mdash; <a href="my-reports.php">View My Incident Reports</a>
                <?php endif; ?>
            </div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="cw-alert cw-alert-error js-server-error"><?= e($error) ?></div>
        <?php endif; ?>

        <section class="cw-panel">
            <form method="POST" action="submit.php" data-validate="incident-submit" novalidate>
                <div class="cw-alert cw-alert-error js-form-error" style="display:none;"></div>
                <input type="hidden" name="csrf_token" value="<?= e($token) ?>">

                <div class="cw-form-group">
                    <label for="title">Incident Title *</label>
                    <input
                        type="text"
                        id="title"
                        name="title"
                        maxlength="150"
                        value="<?= e($formData['title']) ?>"
                        placeholder="e.g., Suspicious Phishing Email Targeting Finance"
                        class="<?= isset($fieldErrors['title']) ? 'cw-input-error' : '' ?>"
                        required
                    >
                    <?php if (isset($fieldErrors['title'])): ?>
                        <span class="cw-field-error"><?= e($fieldErrors['title']) ?></span>
                    <?php endif; ?>
                </div>

                <div class="cw-form-row">
                    <div class="cw-form-group">
                        <label for="incident_type">Incident Category *</label>
                        <select
                            id="incident_type"
                            name="incident_type"
                            class="<?= isset($fieldErrors['incident_type']) ? 'cw-input-error' : '' ?>"
                            required
                        >
                            <option value="">Select category</option>
                            <?php foreach ($categories as $category): ?>
                                <option value="<?= e($category) ?>" <?= $formData['incident_type'] === $category ? 'selected' : '' ?>>
                                    <?= e($category) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <?php if (isset($fieldErrors['incident_type'])): ?>
                            <span class="cw-field-error"><?= e($fieldErrors['incident_type']) ?></span>
                        <?php endif; ?>
                    </div>

                    <div class="cw-form-group">
                        <label for="department_id">Affected Department *</label>
                        <select
                            id="department_id"
                            name="department_id"
                            class="<?= isset($fieldErrors['department_id']) ? 'cw-input-error' : '' ?>"
                            required
                        >
                            <option value="">Select department</option>
                            <?php foreach ($departments as $dept): ?>
                                <option value="<?= e($dept['department_id']) ?>" <?= (string)$formData['department_id'] === (string)$dept['department_id'] ? 'selected' : '' ?>>
                                    <?= e($dept['department_name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <?php if (isset($fieldErrors['department_id'])): ?>
                            <span class="cw-field-error"><?= e($fieldErrors['department_id']) ?></span>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="cw-form-row">
                    <div class="cw-form-group">
                        <label for="affected_system">Affected System / Asset</label>
                        <input
                            type="text"
                            id="affected_system"
                            name="affected_system"
                            maxlength="150"
                            value="<?= e($formData['affected_system']) ?>"
                            placeholder="e.g., Corporate Email, HR Workstation #12"
                            class="<?= isset($fieldErrors['affected_system']) ? 'cw-input-error' : '' ?>"
                        >
                        <?php if (isset($fieldErrors['affected_system'])): ?>
                            <span class="cw-field-error"><?= e($fieldErrors['affected_system']) ?></span>
                        <?php endif; ?>
                    </div>

                    <div class="cw-form-group">
                        <label for="date_occurred">Date and Time Discovered *</label>
                        <input
                            type="datetime-local"
                            id="date_occurred"
                            name="date_occurred"
                            value="<?= e($formData['date_occurred']) ?>"
                            class="<?= isset($fieldErrors['date_occurred']) ? 'cw-input-error' : '' ?>"
                            required
                        >
                        <?php if (isset($fieldErrors['date_occurred'])): ?>
                            <span class="cw-field-error"><?= e($fieldErrors['date_occurred']) ?></span>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="cw-form-group">
                    <label for="description">Incident Description *</label>
                    <textarea
                        id="description"
                        name="description"
                        rows="5"
                        placeholder="Describe what happened, indicators observed, and affected accounts/data..."
                        class="<?= isset($fieldErrors['description']) ? 'cw-input-error' : '' ?>"
                        required
                    ><?= e($formData['description']) ?></textarea>
                    <?php if (isset($fieldErrors['description'])): ?>
                        <span class="cw-field-error"><?= e($fieldErrors['description']) ?></span>
                    <?php endif; ?>
                </div>

                <hr class="cw-divider">
                <h2>Initial Risk Assessment (5&times;5 Matrix)</h2>
                <p class="cw-muted">Risk Score = Likelihood &times; Impact. Scores of 17&ndash;25 are automatically classified as <strong>Critical</strong>.</p>

                <div class="cw-form-row" style="margin-top: 14px;">
                    <div class="cw-form-group">
                        <label for="likelihood">Likelihood (1&ndash;5) *</label>
                        <select
                            id="likelihood"
                            name="likelihood"
                            data-risk-input
                            class="<?= isset($fieldErrors['likelihood']) ? 'cw-input-error' : '' ?>"
                            required
                        >
                            <option value="">Select likelihood</option>
                            <option value="1" <?= (string)$formData['likelihood'] === '1' ? 'selected' : '' ?>>1 - Rare</option>
                            <option value="2" <?= (string)$formData['likelihood'] === '2' ? 'selected' : '' ?>>2 - Unlikely</option>
                            <option value="3" <?= (string)$formData['likelihood'] === '3' ? 'selected' : '' ?>>3 - Possible</option>
                            <option value="4" <?= (string)$formData['likelihood'] === '4' ? 'selected' : '' ?>>4 - Likely</option>
                            <option value="5" <?= (string)$formData['likelihood'] === '5' ? 'selected' : '' ?>>5 - Almost Certain</option>
                        </select>
                        <?php if (isset($fieldErrors['likelihood'])): ?>
                            <span class="cw-field-error"><?= e($fieldErrors['likelihood']) ?></span>
                        <?php endif; ?>
                    </div>

                    <div class="cw-form-group">
                        <label for="impact">Impact (1&ndash;5) *</label>
                        <select
                            id="impact"
                            name="impact"
                            data-risk-input
                            class="<?= isset($fieldErrors['impact']) ? 'cw-input-error' : '' ?>"
                            required
                        >
                            <option value="">Select impact</option>
                            <option value="1" <?= (string)$formData['impact'] === '1' ? 'selected' : '' ?>>1 - Insignificant</option>
                            <option value="2" <?= (string)$formData['impact'] === '2' ? 'selected' : '' ?>>2 - Minor</option>
                            <option value="3" <?= (string)$formData['impact'] === '3' ? 'selected' : '' ?>>3 - Moderate</option>
                            <option value="4" <?= (string)$formData['impact'] === '4' ? 'selected' : '' ?>>4 - Major</option>
                            <option value="5" <?= (string)$formData['impact'] === '5' ? 'selected' : '' ?>>5 - Severe</option>
                        </select>
                        <?php if (isset($fieldErrors['impact'])): ?>
                            <span class="cw-field-error"><?= e($fieldErrors['impact']) ?></span>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="cw-risk-preview" id="riskPreviewBox">
                    Estimated Risk Score: <strong id="riskScoreOutput">--</strong> / 25 &bull;
                    Classification: <span id="riskLevelOutput" class="cw-badge badge-neutral">Not selected</span>
                </div>

                <div class="cw-actions" style="margin-top: 20px;">
                    <button type="submit" class="cw-btn cw-btn-primary">Submit Incident Report</button>
                    <a href="../dashboard.php" class="cw-btn cw-btn-outline">Cancel</a>
                </div>
            </form>
        </section>
    </div>
</div>

<?php renderAppFooter(); ?>
