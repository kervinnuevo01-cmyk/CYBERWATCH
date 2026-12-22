<?php

require_once __DIR__ . "/csrf.php";

if (!function_exists('e')) {
    function e($value): string {
        return htmlspecialchars((string)($value ?? ''), ENT_QUOTES, 'UTF-8');
    }
}

function getIncidentCategories(): array {
    return [
        'Phishing',
        'Malware',
        'Unauthorized Access',
        'Weak Passwords',
        'Suspicious Network Activity',
        'Data Leakage',
        'Lost or Stolen Device',
        'Unauthorized File Modification',
        'Other'
    ];
}

function getIncidentStatuses(): array {
    return [
        'Reported',
        'Under Investigation',
        'Containment',
        'Eradication',
        'Recovery',
        'Closed'
    ];
}

function getSeverityLevels(): array {
    return ['Low', 'Medium', 'High', 'Critical'];
}

function calculateRiskAssessment(int $likelihood, int $impact): array {
    $score = $likelihood * $impact;

    if ($score >= 17) {
        $level = 'Critical';
    } elseif ($score >= 10) {
        $level = 'High';
    } elseif ($score >= 5) {
        $level = 'Medium';
    } else {
        $level = 'Low';
    }

    return [
        'score' => $score,
        'level' => $level,
        'is_critical' => ($level === 'Critical')
    ];
}

function badgeClass(?string $value): string {
    $normalized = strtolower(trim((string)$value));
    $map = [
        'low' => 'badge-low',
        'medium' => 'badge-medium',
        'high' => 'badge-high',
        'critical' => 'badge-critical',
        'reported' => 'badge-reported',
        'under investigation' => 'badge-investigating',
        'containment' => 'badge-containment',
        'eradication' => 'badge-eradication',
        'recovery' => 'badge-recovery',
        'closed' => 'badge-closed',
        'active' => 'badge-low',
        'inactive' => 'badge-critical',
        'success' => 'badge-low',
        'failed' => 'badge-critical',
    ];

    return $map[$normalized] ?? 'badge-neutral';
}

function recordIncidentUpdate(
    PDO $pdo,
    int $incidentId,
    ?int $userId,
    string $actionType,
    ?string $previousStatus = null,
    ?string $newStatus = null,
    ?string $findings = null,
    ?string $responseActions = null,
    ?string $resolutionDetails = null,
    ?string $notes = null
): void {
    $stmt = $pdo->prepare("
        INSERT INTO incident_updates
        (
            incident_id,
            user_id,
            action_type,
            previous_status,
            new_status,
            findings,
            response_actions,
            resolution_details,
            notes
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ");

    $stmt->execute([
        $incidentId,
        $userId,
        $actionType,
        $previousStatus,
        $newStatus,
        $findings,
        $responseActions,
        $resolutionDetails,
        $notes
    ]);
}

function renderAppHead(string $title): void {
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($title) ?> | CYBERWATCH</title>
    <link rel="stylesheet" href="/cyberwatch/assets/css/app.css?v=5">
</head>
<body>
    <?php
}

function renderAppHeader(string $activeNav = ''): void {
    $csrfToken = function_exists('generateCSRFToken') ? generateCSRFToken() : '';
    $fullName = $_SESSION['full_name'] ?? 'User';
    $role = $_SESSION['role'] ?? '';
    ?>
<header class="cw-topbar">
    <div class="cw-topbar-inner">
        <div class="cw-brand">
            <div class="cw-shield">CW</div>
            <div>
                <a href="/cyberwatch/dashboard.php" class="cw-brand-title">CYBERWATCH</a>
                <div class="cw-brand-sub">Cybersecurity Incident Reporting &amp; Threat Monitoring</div>
            </div>
        </div>

        <nav class="cw-nav" aria-label="Main Navigation">
            <a href="/cyberwatch/dashboard.php" class="<?= $activeNav === 'dashboard' ? 'active' : '' ?>">
                <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>
                Dashboard
            </a>

            <?php if (hasPermission('incidents.submit')): ?>
                <a href="/cyberwatch/incidents/submit.php" class="<?= $activeNav === 'submit' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg>
                    Report Incident
                </a>
            <?php endif; ?>

            <?php if (hasPermission('incidents.view_own')): ?>
                <a href="/cyberwatch/incidents/my-reports.php" class="<?= $activeNav === 'my-reports' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg>
                    My Reports
                </a>
            <?php endif; ?>

            <?php if (hasPermission('incidents.investigate_assigned')): ?>
                <a href="/cyberwatch/incidents/assigned.php" class="<?= $activeNav === 'assigned' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
                    Assigned
                </a>
            <?php endif; ?>

            <?php if (hasPermission('incidents.view_all')): ?>
                <a href="/cyberwatch/incidents/index.php" class="<?= $activeNav === 'incidents' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    All Incidents
                </a>
            <?php endif; ?>

            <?php if (hasPermission('reports.generate_all') || hasPermission('reports.generate_own')): ?>
                <a href="/cyberwatch/incidents/reports.php" class="<?= $activeNav === 'reports' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>
                    Reports
                </a>
            <?php endif; ?>

            <?php if (hasPermission('users.manage')): ?>
                <a href="/cyberwatch/admin/users.php" class="<?= $activeNav === 'users' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
                    Users
                </a>
            <?php endif; ?>

            <?php if (hasPermission('audit.view')): ?>
                <a href="/cyberwatch/auditor/index.php" class="<?= $activeNav === 'audit' ? 'active' : '' ?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
                    Audit Trail
                </a>
            <?php endif; ?>
        </nav>

        <div class="cw-user-box">
            <div class="cw-user-meta">
                <span class="cw-user-name"><?= e($fullName) ?></span>
                <span class="cw-user-role"><?= e($role) ?></span>
            </div>
            <?php if (currentUserRole() !== 'System Administrator'): ?>
                <a href="/cyberwatch/profile.php" class="cw-btn <?= $activeNav === 'profile' ? 'cw-btn-primary' : 'cw-btn-outline' ?> cw-btn-sm">Profile</a>
            <?php endif; ?>
            <button type="button" class="cw-btn cw-btn-outline cw-btn-sm" data-logout-trigger>Log Out</button>
        </div>
    </div>
</header>
<main class="cw-main">
    <?php
}

function renderAppFooter(): void {
    $csrfToken = function_exists('generateCSRFToken') ? generateCSRFToken() : '';
    ?>
</main>

<!-- Logout Confirmation Modal -->
<div class="cw-modal-backdrop cw-no-print" id="cwLogoutModal" role="dialog" aria-modal="true" aria-labelledby="cwLogoutModalTitle">
    <div class="cw-modal">
        <h3 id="cwLogoutModalTitle">Confirm Logout</h3>
        <p>Are you sure you want to log out?</p>
        <form action="/cyberwatch/logout.php" method="POST" id="cwLogoutForm" class="cw-logout-form">
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <div class="cw-modal-actions">
                <button type="button" class="cw-btn cw-btn-outline" id="cwLogoutCancel">Cancel</button>
                <button type="submit" class="cw-btn cw-btn-danger">Logout</button>
            </div>
        </form>
    </div>
</div>

<script src="/cyberwatch/assets/js/validation.js?v=4"></script>
</body>
</html>
    <?php
}
