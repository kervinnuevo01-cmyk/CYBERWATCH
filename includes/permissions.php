<?php

require_once __DIR__ . "/auth.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/audit.php";

// Check whether the current user has a permission
function hasPermission($permissionKey) {

    if (!isset($_SESSION['user_id'])) {
        return false;
    }

    global $pdo;

    $sql = "
        SELECT permission_id
        FROM permissions
        WHERE permission_key = ?
        LIMIT 1
    ";

    $stmt = $pdo->prepare($sql);
    $stmt->execute([$permissionKey]);

    $permission = $stmt->fetch();

    if (!$permission) {
        return false;
    }

    $permissionId = $permission['permission_id'];
    $userId = $_SESSION['user_id'];

    // Check additional user permission
    $sql = "
        SELECT permission_id
        FROM user_permissions
        WHERE user_id = ?
        AND permission_id = ?
    ";

    $stmt = $pdo->prepare($sql);
    $stmt->execute([$userId, $permissionId]);

    if ($stmt->fetch()) {
        return true;
    }

    // Check role permission
    $sql = "
        SELECT permission_id
        FROM role_permissions
        WHERE role_id = (
            SELECT role_id
            FROM users
            WHERE user_id = ?
            AND account_status = 'Active'
        )
        AND permission_id = ?
    ";

    $stmt = $pdo->prepare($sql);
    $stmt->execute([$userId, $permissionId]);

    return (bool) $stmt->fetch();

}

// Restrict access to pages and functions
function requirePermission($permissionKey) {

    requireLogin();

    if (!hasPermission($permissionKey)) {

        $uri = $_SERVER['REQUEST_URI'] ?? 'unknown';
        logAudit(
            "UNAUTHORIZED_ACCESS",
            "Blocked access to " . $uri . " (missing permission: " . $permissionKey . ")"
        );

        http_response_code(403);

        exit("Access Denied: You do not have permission.");

    }

}
