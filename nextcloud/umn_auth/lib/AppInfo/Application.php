<?php
declare(strict_types=1);

namespace OCA\UMNAuth\AppInfo;

use OCA\UMNAuth\Listener\LoginCredentialsListener;
use OCA\UMNAuth\Listener\PostLoginListener;
use OCA\UMNAuth\UserBackend;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\IConfig;
use OCP\IUserManager;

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
        // Persist the password before files_external's PostLoginEvent listener
        // (MountCacheService, priority 0) constructs the root DAV mount.
        $context->registerEventListener(\OCP\User\Events\PostLoginEvent::class, LoginCredentialsListener::class, 100);
        // Initialize the user root only after MountCacheService has registered
        // the now-authenticated external root mount.
        $context->registerEventListener(\OCP\User\Events\PostLoginEvent::class, PostLoginListener::class, -100);
        $userManager = $this->getContainer()->get(IUserManager::class);
        $config = $this->getContainer()->get(IConfig::class);
        $version = $config->getSystemValueString('version', '0.0.0');

        if (version_compare($version, '32.0.0', '<')) {
            throw new \RuntimeException('UMN Shared Identity requires Nextcloud 32 or newer.');
        }

        $existingBackends = $userManager->getBackends();
        $userManager->clearBackends();
        $userManager->registerBackend(new UserBackend());

        foreach ($existingBackends as $backend) {
            $userManager->registerBackend($backend);
        }
    }

    private function syncSharedIdentityEmails(): void {
        $databasePath = trim((string)getenv('UMN_AUTH_DATABASE_PATH'));
        if ($databasePath === '' || !is_readable($databasePath)) {
            return;
        }

        try {
            $config = $this->getContainer()->get(IConfig::class);
            $lastSync = (int)$config->getAppValue(self::APP_ID, 'email_sync_at', '0');
            if (time() - $lastSync < 5) {
                return;
            }

            $pdo = new \PDO('sqlite:file:' . $databasePath . '?mode=ro', null, null, [
                \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ]);
            $pdo->exec('PRAGMA query_only=ON');
            $users = $this->getContainer()->get(IUserManager::class);
            $rows = $pdo->query(
                "SELECT username, email FROM accounts
                 WHERE lower(status) = 'active' AND email_verified_at > 0"
            );
            foreach ($rows as $row) {
                $username = (string)($row['username'] ?? '');
                $email = strtolower(trim((string)($row['email'] ?? '')));
                if ($username === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    continue;
                }
                $user = $users->get($username);
                if ($user === null) {
                    continue;
                }
                if (strtolower((string)$user->getSystemEMailAddress()) !== $email) {
                    $user->setSystemEMailAddress($email);
                }
                // Nextcloud only allows primary addresses verified by its own
                // AccountManager. UMN email verification is authoritative, but
                // must not be forged as a local Nextcloud verification event.
                // getEMailAddress() falls back to the system email address.
            }
            $config->setAppValue(self::APP_ID, 'email_sync_at', (string)time());
        } catch (\Throwable $exception) {
            \OC::$server->get(\Psr\Log\LoggerInterface::class)->warning(
                'UMN shared identity email synchronization failed.',
                ['app' => self::APP_ID, 'exception' => $exception]
            );
        }
    }

    public function boot(IBootContext $context): void {
        // Keep Nextcloud's native password-reset flow pointed at the exact
        // UMN mailbox stored in the shared identity database.
        $this->syncSharedIdentityEmails();
        // Add the UMN-branded per-file cache progress panel to the Files UI.
        \OCP\Util::addScript(self::APP_ID, "cache-progress");
    }
}
