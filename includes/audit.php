<?php

require_once __DIR__ . "/session.php";
require_once __DIR__ . "/../config/database.php";

if (!function_exists("logAudit")) {

    function logAudit($action, $details = "", $userIdOverride = null) {

        global $pdo;

        $userId = $userIdOverride !== null ? $userIdOverride : ($_SESSION["user_id"] ?? null);
        $ipAddress = $_SERVER["REMOTE_ADDR"] ?? null;

        try {
            $sql = "
                INSERT INTO audit_logs
                (user_id, action, details, ip_address)
                VALUES (?, ?, ?, ?)
            ";

            $stmt = $pdo->prepare($sql);

            $stmt->execute([
                $userId,
                $action,
                $details,
                $ipAddress
            ]);
        } catch (Throwable $e) {
            error_log("Audit log failure: " . $e->getMessage());
        }

    }

}
