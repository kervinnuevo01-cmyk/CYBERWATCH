<?php

/**
 * Native PHP Gmail SMTP Mailer for CYBERWATCH OTP Delivery
 * Uses PHP streams + OpenSSL (no external frameworks or third-party auth services).
 */

function cwSanitizeHeaderValue(string $value): string {
    return trim(str_replace(["\r", "\n"], '', $value));
}

function cwSmtpReadResponse($socket): array {
    $fullResponse = '';
    $code = 0;

    while (($line = fgets($socket, 515)) !== false) {
        $fullResponse .= $line;
        if (strlen($line) >= 4 && $line[3] === ' ') {
            $code = (int) substr($line, 0, 3);
            break;
        }
        if (strlen($line) < 4) {
            break;
        }
    }

    return ['code' => $code, 'message' => trim($fullResponse)];
}

function cwSmtpCommand($socket, string $command, array $expectedCodes): array {
    fwrite($socket, $command . "\r\n");
    $resp = cwSmtpReadResponse($socket);

    if (!in_array($resp['code'], $expectedCodes, true)) {
        throw new RuntimeException(
            "SMTP command failed (expected " . implode('/', $expectedCodes) . ", got {$resp['code']}): {$resp['message']}"
        );
    }

    return $resp;
}

function cwSendSmtpMail(array $config, string $toEmail, string $toName, string $subject, string $htmlBody, string $textBody): void {
    if (!extension_loaded('openssl')) {
        throw new RuntimeException("PHP OpenSSL extension is not enabled in XAMPP.");
    }

    $host = (string)($config['smtp_host'] ?? 'smtp.gmail.com');
    $port = (int)($config['smtp_port'] ?? 587);
    $encryption = strtolower((string)($config['smtp_encryption'] ?? 'tls'));
    if ($port === 465) {
        $encryption = 'ssl';
    } elseif ($port === 587 && $encryption === 'ssl') {
        $encryption = 'tls';
    }
    $username = trim((string)($config['smtp_username'] ?? ''));
    $password = str_replace(' ', '', (string)($config['smtp_password'] ?? ''));
    $fromEmail = cwSanitizeHeaderValue((string)($config['from_email'] ?: $username));
    $fromName = cwSanitizeHeaderValue((string)($config['from_name'] ?? 'CYBERWATCH Security'));
    $timeout = max(10, (int)($config['timeout_seconds'] ?? 15));

    $safeToEmail = cwSanitizeHeaderValue($toEmail);
    $safeToName = cwSanitizeHeaderValue($toName);
    $safeSubject = cwSanitizeHeaderValue($subject);

    if (!filter_var($safeToEmail, FILTER_VALIDATE_EMAIL)) {
        throw new RuntimeException("Recipient email address is invalid.");
    }

    $connectHost = $host;
    if (filter_var($host, FILTER_VALIDATE_IP) === false && gethostbyname($host) === $host && function_exists('dns_get_record')) {
        $records = @dns_get_record($host, DNS_A);
        if (!empty($records[0]['ip'])) {
            $connectHost = $records[0]['ip'];
        }
    }

    $remote = ($encryption === 'ssl' ? 'ssl://' : 'tcp://') . $connectHost . ':' . $port;

    $caFile = ini_get('openssl.cafile') ?: ini_get('curl.cainfo');
    $sslOptions = [
        'verify_peer' => true,
        'verify_peer_name' => true,
        'peer_name' => $host,
        'SNI_enabled' => true,
        'allow_self_signed' => false,
    ];
    if ($caFile && is_file($caFile)) {
        $sslOptions['cafile'] = $caFile;
    }

    $context = stream_context_create(['ssl' => $sslOptions]);
    $errno = 0;
    $errstr = '';

    $socket = @stream_socket_client($remote, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
    if (!$socket) {
        throw new RuntimeException("Unable to connect to Gmail SMTP ({$remote}): {$errstr} ({$errno})");
    }

    stream_set_timeout($socket, $timeout);

    try {
        $greeting = cwSmtpReadResponse($socket);
        if ($greeting['code'] !== 220) {
            throw new RuntimeException("Unexpected SMTP greeting: {$greeting['message']}");
        }

        cwSmtpCommand($socket, "EHLO localhost", [250]);

        if ($encryption === 'tls') {
            cwSmtpCommand($socket, "STARTTLS", [220]);

            $cryptoMethod = STREAM_CRYPTO_METHOD_TLS_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $cryptoMethod |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }

            while (openssl_error_string() !== false) {
                // Drain stale OpenSSL error queue
            }

            if (!@stream_socket_enable_crypto($socket, true, $cryptoMethod)) {
                $sslErr = openssl_error_string() ?: '';
                $lastErr = error_get_last();
                $detail = trim($sslErr . ' ' . ($lastErr['message'] ?? ''));
                throw new RuntimeException(
                    "Failed to negotiate TLS encryption with Gmail SMTP" . ($detail !== '' ? " ({$detail})" : ".")
                );
            }

            cwSmtpCommand($socket, "EHLO localhost", [250]);
        }

        cwSmtpCommand($socket, "AUTH LOGIN", [334]);
        cwSmtpCommand($socket, base64_encode($username), [334]);
        cwSmtpCommand($socket, base64_encode($password), [235]);

        cwSmtpCommand($socket, "MAIL FROM:<{$fromEmail}>", [250]);
        cwSmtpCommand($socket, "RCPT TO:<{$safeToEmail}>", [250, 251]);
        cwSmtpCommand($socket, "DATA", [354]);

        $boundary = "cw_" . bin2hex(random_bytes(12));
        $headers = [
            "Date: " . date('r'),
            "From: \"{$fromName}\" <{$fromEmail}>",
            "To: \"{$safeToName}\" <{$safeToEmail}>",
            "Subject: =?UTF-8?B?" . base64_encode($safeSubject) . "?=",
            "MIME-Version: 1.0",
            "Content-Type: multipart/alternative; boundary=\"{$boundary}\"",
        ];

        $body = implode("\r\n", $headers) . "\r\n\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: 8bit\r\n\r\n"
            . $textBody . "\r\n\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: text/html; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: 8bit\r\n\r\n"
            . $htmlBody . "\r\n\r\n"
            . "--{$boundary}--\r\n";

        // Normalize CRLF and dot-stuff lines starting with '.'
        $normalized = str_replace(["\r\n", "\r"], "\n", $body);
        $lines = explode("\n", $normalized);
        foreach ($lines as &$line) {
            if (isset($line[0]) && $line[0] === '.') {
                $line = '.' . $line;
            }
        }
        unset($line);

        fwrite($socket, implode("\r\n", $lines) . "\r\n.\r\n");
        $dataResp = cwSmtpReadResponse($socket);
        if ($dataResp['code'] !== 250) {
            throw new RuntimeException("SMTP DATA rejected ({$dataResp['code']}): {$dataResp['message']}");
        }

        @fwrite($socket, "QUIT\r\n");
    } finally {
        fclose($socket);
    }
}

function sendGmailOtpEmail(string $toEmail, string $toName, string $otp): array {
    $config = require __DIR__ . "/../config/mail.php";

    $username = trim((string)($config['smtp_username'] ?? ''));
    $password = trim((string)($config['smtp_password'] ?? ''));
    $fallback = (bool)($config['local_dev_fallback'] ?? true);

    $isPlaceholder = ($username === '' || $password === ''
        || $username === 'your_gmail@gmail.com'
        || $password === 'your_16_char_app_password');

    if ($isPlaceholder) {
        return [
            'sent' => false,
            'mode' => $fallback ? 'local_fallback' : 'error',
            'error' => 'Gmail SMTP credentials are not configured in config/mail.php yet.'
        ];
    }

    $safeName = htmlspecialchars($toName, ENT_QUOTES, 'UTF-8');
    $safeOtp = htmlspecialchars($otp, ENT_QUOTES, 'UTF-8');
    $subject = "CYBERWATCH Login Verification Code (OTP)";

    $textBody = "Hello {$toName},\n\n"
        . "Your CYBERWATCH one-time verification code (OTP) is: {$otp}\n\n"
        . "This code expires in 5 minutes. If you did not attempt to sign in, please report this immediately.\n\n"
        . "- CYBERWATCH Security Team";

    $htmlBody = "
        <div style='font-family:Arial,sans-serif;background:#0f172a;color:#f8fafc;padding:24px;border-radius:10px;max-width:520px;'>
            <h2 style='color:#38bdf8;margin-top:0;'>CYBERWATCH Verification</h2>
            <p>Hello <strong>{$safeName}</strong>,</p>
            <p>Use the one-time verification code below to complete your sign-in:</p>
            <div style='background:#1e293b;border:1px solid #334155;padding:16px;text-align:center;border-radius:8px;margin:20px 0;'>
                <span style='font-size:30px;font-weight:bold;letter-spacing:6px;color:#38bdf8;'>{$safeOtp}</span>
            </div>
            <p style='color:#cbd5e1;font-size:13px;'>This code will expire in <strong>5 minutes</strong>. Do not share it with anyone.</p>
        </div>
    ";

    try {
        cwSendSmtpMail($config, $toEmail, $toName, $subject, $htmlBody, $textBody);
        return [
            'sent' => true,
            'mode' => 'smtp',
            'error' => ''
        ];
    } catch (Throwable $e) {
        $firstErr = $e->getMessage();

        // If STARTTLS on port 587 fails (e.g. local firewall/TLS negotiation), retry implicit SSL on port 465
        if ((int)($config['smtp_port'] ?? 587) === 587 && stripos($firstErr, '535') === false) {
            try {
                $sslConfig = $config;
                $sslConfig['smtp_port'] = 465;
                $sslConfig['smtp_encryption'] = 'ssl';
                cwSendSmtpMail($sslConfig, $toEmail, $toName, $subject, $htmlBody, $textBody);
                return [
                    'sent' => true,
                    'mode' => 'smtp',
                    'error' => ''
                ];
            } catch (Throwable $e2) {
                $firstErr .= ' | SSL 465 fallback: ' . $e2->getMessage();
            }
        }

        error_log("CYBERWATCH Gmail SMTP Error: " . $firstErr);
        $friendlyErr = (stripos($firstErr, 'getaddrinfo') !== false || stripos($firstErr, 'Unable to connect') !== false)
            ? 'Gmail SMTP is unreachable right now (check your internet/Wi-Fi connection or restart Apache if you just reconnected).'
            : $firstErr;
        return [
            'sent' => false,
            'mode' => $fallback ? 'local_fallback' : 'error',
            'error' => $friendlyErr
        ];
    }
}

function cwMaskEmail(string $email): string {
    $parts = explode('@', $email, 2);
    if (count($parts) !== 2) {
        return '***';
    }
    $local = $parts[0];
    $domain = $parts[1];
    $visible = strlen($local) > 2 ? substr($local, 0, 2) : substr($local, 0, 1);
    return $visible . str_repeat('*', max(3, strlen($local) - strlen($visible))) . '@' . $domain;
}

function issueLoginOtp(PDO $pdo, array $user): array {
    $userId = (int) $user['user_id'];

    // Invalidate any previous active OTPs for this user
    $invalidate = $pdo->prepare("UPDATE login_otps SET used = 1 WHERE user_id = ? AND used = 0");
    $invalidate->execute([$userId]);

    $otp = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $otpHash = password_hash($otp, PASSWORD_DEFAULT);

    $insert = $pdo->prepare("
        INSERT INTO login_otps (user_id, otp_hash, expires_at)
        VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 5 MINUTE))
    ");
    $insert->execute([$userId, $otpHash]);

    $mailResult = sendGmailOtpEmail((string)$user['email'], (string)$user['full_name'], $otp);

    return [
        'otp' => $otp,
        'mail' => $mailResult
    ];
}

