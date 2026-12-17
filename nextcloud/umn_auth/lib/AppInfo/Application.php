<?php
declare(strict_types=1);

namespace OCA\\UMNAuth\\AppInfo;

use OCA\\UMNAuth\\UserBackend;
use OCP\\AppFramework\\App;
use OCP\\AppFramework\\Bootstrap\\IBootstrap;
use OCP\\AppFramework\\Bootstrap\\IBootContext;
use OCP\\AppFramework\\Bootstrap\\IRegistrationContext;
use OCP\\IConfig;
use OCP\\IUserManager;

/**
 * Register UMN as the authoritative identity backend before Nextcloud handles
 * authentication. Preserve all existing backends as fallbacks for system-only
 * accounts, but let the shared UMN database win for UMN usernames.
 */
final class Application extends App implements IBootstrap {
    public const APP_ID = 'umn_auth';

    public function __construct(array $urlParams = []) {
        parent::__construct(self::APP_ID, $urlParams);
    }

    public function register(IRegistrationContext $context): void {
        $userManager = $this->getContainer()->get(IUserManager::class);
        $config = $this->getContainer()->get(IConfig::class);
        $version = $config->getSystemValueString('version', '0.0.0');

        if (version_compare($version, '32.0.0', '<')) {
            throw new RuntimeException('UMN Shared Identity requires Nextcloud 32 or newer.');
        }

        $existingBackends = $userManager->getBackends();
        $userManager->clearBackends();
        $userManager->registerBackend(new UserBackend());

        foreach ($existingBackends as $backend) {
            $userManager->registerBackend($backend);
        }
    }

    public function boot(IBootContext $context): void {
        // The backend is registered in the early registration phase, before
        // Nextcloud processes the login request. No per-request hooks required.
    }
}
