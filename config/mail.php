<?php

/**
 * CYBERWATCH Gmail SMTP Mailer Configuration
 *
 * To enable live Gmail delivery:
 * 1. Turn on 2-Step Verification on your Google Account.
 * 2. Generate a 16-character App Password at https://myaccount.google.com/apppasswords
 * 3. Replace smtp_username, smtp_password, and from_email below.
 *
 * When credentials are left empty/default or the machine is offline,
 * local_dev_fallback = true keeps local XAMPP testing working without errors.
 */

return [
    'smtp_host' => 'smtp.gmail.com',
    'smtp_port' => 587,          // 587 for TLS (STARTTLS), or 465 for SSL
    'smtp_encryption' => 'tls',  // 'tls' or 'ssl'
    'smtp_username' => 'claireumali2@gmail.com',
    'smtp_password' => 'jrwi pedd dabl ajwm',
    'from_email' => 'claireumali2@gmail.com',
    'from_name' => 'CYBERWATCH Security',
    'timeout_seconds' => 10,
    'local_dev_fallback' => true,
];
