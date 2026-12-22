<?php

require_once __DIR__ . "/includes/session.php";

$isLoggedIn = isset($_SESSION['user_id']);
$pageTitle = "CYBERWATCH | Cybersecurity Incident Reporting & Threat Monitoring";
?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo htmlspecialchars($pageTitle, ENT_QUOTES, 'UTF-8'); ?></title>
    <link rel="stylesheet" href="assets/css/style.css?v=7">
</head>

<body>

    <div class="container">

        <h1>CYBERWATCH</h1>

        <h2>
            Cybersecurity Incident Reporting
            and Threat Monitoring System
        </h2>

        <p>
            Enterprise Information Security platform for reporting threats,
            assessing risk (5&times;5 matrix), managing incident response, and
            maintaining an immutable security audit trail.
        </p>

        <div style="margin-top: 28px;">
            <?php if ($isLoggedIn): ?>
                <a href="dashboard.php" class="cta-btn">
                    Go to Security Dashboard
                </a>
            <?php else: ?>
                <a href="login.php" class="cta-btn">
                    Sign In to CYBERWATCH
                </a>
            <?php endif; ?>
        </div>

    </div>

</body>

</html>
