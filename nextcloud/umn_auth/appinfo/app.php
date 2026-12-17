<?php
declare(strict_types=1);

/*
 * UMN Shared Identity is registered ahead of Nextcloud's local database
 * backend. This makes the UMN accounts table authoritative when a UID exists
 * in both places, while preserving the local backend for the Nextcloud admin
 * and other system-only accounts.
 */
require_once __DIR__ . '/../lib/UserBackend.php';

if (!defined('UMN_SHARED_IDENTITY_BACKEND_REGISTERED')) {
    define('UMN_SHARED_IDENTITY_BACKEND_REGISTERED', true);

    $userManager = \OC::$server->getUserManager();
    $existingBackends = $userManager->getBackends();

    $userManager->clearBackends();
    $userManager->registerBackend(new \OCA\UMNAuth\UserBackend());

    foreach ($existingBackends as $backend) {
        $userManager->registerBackend($backend);
    }
}
