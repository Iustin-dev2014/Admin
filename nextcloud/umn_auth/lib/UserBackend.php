<?php
declare(strict_types=1);

namespace OCA\UMNAuth;

use PDO;
use PDOException;
use OCP\User\Backend\ICheckPasswordBackend;
use OCP\User\Backend\ISetPasswordBackend;

/**
 * Nextcloud user backend backed by the exact SQLite accounts table used by
 * signup.api.umn.internal and UMN Cloud WebDAV.
 *
 * The database is mounted read-only for authentication reads. Password
 * changes are written to the same database using the same PBKDF2 parameters
 * as server/umn_cloud.py.
 */
final class UserBackend extends \OC\User\Backend implements ICheckPasswordBackend, ISetPasswordBackend {
    private const PBKDF2_ROUNDS = 310000;
    private const HASH_BYTES = 32;
    private const MIN_PASSWORD_LENGTH = 12;
    private const MAX_PASSWORD_LENGTH = 256;

    private function databasePath(): string {
        $path = trim((string)getenv('UMN_AUTH_DATABASE_PATH'));
        if ($path === '') {
            throw new \RuntimeException('UMN_AUTH_DATABASE_PATH is not configured.');
        }
        if (!is_file($path) || !is_readable($path)) {
            throw new \RuntimeException('The shared UMN accounts database is unavailable.');
        }
        return $path;
    }

    private function connect(bool $readOnly = true): PDO {
        $path = $this->databasePath();
        $dsn = $readOnly
            ? 'sqlite:file:' . $path . '?mode=ro'
            : 'sqlite:' . $path;
        $pdo = new PDO($dsn, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_TIMEOUT => 5,
        ]);
        $pdo->exec('PRAGMA busy_timeout=5000');
        if ($readOnly) {
            $pdo->exec('PRAGMA query_only=ON');
        }
        return $pdo;
    }

    private function findByIdentity(string $identity): ?array {
        if ($identity === '' || strlen($identity) > 256 || str_contains($identity, "\0")) {
            return null;
        }
        $pdo = $this->connect();
        $statement = $pdo->prepare(
            "SELECT user_id, username, email, password_salt, password_hash, status, email_verified_at
             FROM accounts
             WHERE (username = :username COLLATE NOCASE OR email = :email COLLATE NOCASE)
               AND lower(trim(status)) = 'active' AND COALESCE(CAST(email_verified_at AS INTEGER), 0) > 0
             LIMIT 1"
        );
        $statement->execute([':username' => $identity, ':email' => $identity]);
        $row = $statement->fetch();
        return is_array($row) ? $row : null;
    }

    private function findByUid(string $uid): ?array {
        if ($uid === '' || strlen($uid) > 64 || str_contains($uid, "\0")) {
            return null;
        }
        $pdo = $this->connect();
        $statement = $pdo->prepare(
            "SELECT username, email, status, email_verified_at
             FROM accounts
             WHERE username = :username COLLATE NOCASE
               AND lower(trim(status)) = 'active' AND COALESCE(CAST(email_verified_at AS INTEGER), 0) > 0
             LIMIT 1"
        );
        $statement->execute([':username' => $uid]);
        $row = $statement->fetch();
        return is_array($row) ? $row : null;
    }

    public function checkPassword(string $loginName, string $password): string|false {
        try {
            if ($password === '' || strlen($password) > self::MAX_PASSWORD_LENGTH) {
                return false;
            }
            $row = $this->findByIdentity($loginName);
            if (!$row) {
                return false;
            }
            $salt = (string)$row['password_salt'];
            $expected = (string)$row['password_hash'];
            if ($salt === '' || strlen($expected) !== self::HASH_BYTES) {
                return false;
            }
            $actual = hash_pbkdf2(
                'sha256',
                $password,
                $salt,
                self::PBKDF2_ROUNDS,
                self::HASH_BYTES,
                true
            );
            if (!hash_equals($expected, $actual)) {
                return false;
            }
            // Do not touch the user's filesystem while checkPassword() is running.
            // Nextcloud's password::logincredentials external mount (UMN Cloud root)
            // receives the just-validated credentials only after this method returns.
            // Trying getUserFolder() here raises StorageNotAvailableException
            // ("No login credentials saved") and incorrectly rejects a valid login.
            return (string)$row['username'];
        } catch (\Throwable $exception) {
            $this->logDatabaseFailure('password_check', $exception);
            return false;
        }
    }

    /**
     * Provision Nextcloud's native per-user home/storage on the first successful
     * UMN login. A custom password backend does not automatically run the
     * first-login setup that OIDC authenticators normally perform. Without this,
     * authentication succeeds but Files throws NotFoundException because the
     * user's root storage has never been initialized.
     *
     * The UMN Cloud root remains the external WebDAV mount; this only creates
     * Nextcloud's own home/storage metadata and does not copy or move user files.
     */
    public function initializeFirstLogin(string $uid): void {
        $userManager = \OC::$server->get(\OCP\IUserManager::class);
        $user = $userManager->get($uid);
        if ($user === null) {
            return;
        }
        $firstLogin = $user->getLastLogin() === 0;

        // This method is invoked from an authenticated post-login request.
        // Never run it from checkPassword(): password::logincredentials has not
        // persisted the just-validated credentials at that point.
        try {
            $config = \OC::$server->get(\OCP\IConfig::class);
            $version = $config->getSystemValueString('version', '0.0.0');
            if (version_compare($version, '34.0.0', '>=')) {
                $setupManager = \OC::$server->get(\OCP\Files\ISetupManager::class);
                $setupComplete = $setupManager->isSetupComplete($user);
                // CacheProgressController polls while a file snapshot is running.
                // Once the native home is ready, never re-open the external WebDAV
                // mount on every poll; that would add a PROPFIND to each status check.
                if ($setupComplete && !$firstLogin) {
                    return;
                }
                if (!$setupComplete) {
                    $setupManager->setupForUser($user);
                }
            } else {
                \OC_Util::setupFS($uid);
            }
            $userFolder = \OC::$server->get(\OCP\Files\IRootFolder::class)->getUserFolder($uid);
            if ($firstLogin) {
                \OC_Util::copySkeleton($uid, $userFolder);
            }
        } catch (\Throwable $exception) {
            // A transient WebDAV/login-credentials availability problem must
            // never turn a valid UMN password into a failed Nextcloud login.
            // Keep lastLogin at zero so the next authenticated page load retries.
            \OC::$server->get(\Psr\Log\LoggerInterface::class)->warning(
                'UMN Cloud first-login filesystem bootstrap deferred until the authenticated WebDAV credentials are available.',
                ['app' => 'umn_auth', 'uid' => $uid, 'exception' => $exception]
            );
            return;
        }

        if ($firstLogin) {
            $eventDispatcher = \OC::$server->get(\OCP\EventDispatcher\IEventDispatcher::class);
            $eventDispatcher->dispatch(
                \OCP\IUser::class . '::firstLogin',
                new \Symfony\Component\EventDispatcher\GenericEvent($user)
            );
            $eventDispatcher->dispatchTyped(
                new \OCP\User\Events\UserFirstTimeLoggedInEvent($user)
            );
        }
        $user->updateLastLoginTimestamp();
    }

    public function userExists($uid): bool {
        try {
            // Nextcloud calls userExists() before checkPassword() for native
            // browser login. Accept both canonical usernames and verified UMN
            // email aliases here; checkPassword() still returns the canonical UID.
            return $this->findByIdentity((string)$uid) !== null;
        } catch (\Throwable $exception) {
            $this->logDatabaseFailure('user_lookup', $exception);
            return false;
        }
    }

    public function getUsers($search = '', $limit = null, $offset = null): array {
        try {
            $pdo = $this->connect();
            $search = trim((string)$search);
            $sql = "SELECT username FROM accounts
                    WHERE lower(trim(status)) = 'active' AND COALESCE(CAST(email_verified_at AS INTEGER), 0) > 0";
            $params = [];
            if ($search !== '') {
                $sql .= " AND (username LIKE :username ESCAPE '\\' OR email LIKE :email ESCAPE '\\')";
                $escaped = strtr($search, ['\\' => '\\\\', '%' => '\\%', '_' => '\\_']);
                $params[':username'] = '%' . $escaped . '%';
                $params[':email'] = '%' . $escaped . '%';
            }
            $sql .= ' ORDER BY username COLLATE NOCASE';
            if ($limit !== null) {
                $sql .= ' LIMIT :limit OFFSET :offset';
                $params[':limit'] = max(0, (int)$limit);
                $params[':offset'] = max(0, (int)($offset ?? 0));
            } elseif ($offset !== null && (int)$offset > 0) {
                $sql .= ' LIMIT -1 OFFSET :offset';
                $params[':offset'] = max(0, (int)$offset);
            }
            $statement = $pdo->prepare($sql);
            foreach ($params as $key => $value) {
                $statement->bindValue($key, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
            }
            $statement->execute();
            return array_values(array_map(
                static fn(array $row): string => (string)$row['username'],
                $statement->fetchAll()
            ));
        } catch (\Throwable $exception) {
            $this->logDatabaseFailure('user_listing', $exception);
            return [];
        }
    }

    public function getDisplayName($uid): string {
        try {
            $row = $this->findByUid((string)$uid);
            return $row ? (string)$row['username'] : (string)$uid;
        } catch (\Throwable $exception) {
            $this->logDatabaseFailure('display_name', $exception);
            return (string)$uid;
        }
    }

    public function hasUserListings(): bool {
        return true;
    }

    public function getBackendName(): string {
        return 'UMN Shared Identity Database';
    }

    public function setPassword(string $uid, string $password): bool {
        if (strlen($password) < self::MIN_PASSWORD_LENGTH
            || strlen($password) > self::MAX_PASSWORD_LENGTH
            || str_contains($password, "\0")) {
            return false;
        }
        try {
            $salt = random_bytes(16);
            $hash = hash_pbkdf2(
                'sha256',
                $password,
                $salt,
                self::PBKDF2_ROUNDS,
                self::HASH_BYTES,
                true
            );
            $pdo = $this->connect(false);
            $statement = $pdo->prepare(
                "UPDATE accounts
                 SET password_salt = :salt,
                     password_hash = :hash,
                     session_version = session_version + 1
                 WHERE username = :username COLLATE NOCASE AND lower(trim(status)) = 'active'"
            );
            $statement->bindValue(':salt', $salt, PDO::PARAM_LOB);
            $statement->bindValue(':hash', $hash, PDO::PARAM_LOB);
            $statement->bindValue(':username', $uid, PDO::PARAM_STR);
            $statement->execute();
            return $statement->rowCount() === 1;
        } catch (\Throwable $exception) {
            $this->logDatabaseFailure('password_update', $exception);
            return false;
        }
    }

    private function logDatabaseFailure(string $operation, \Throwable $exception): void {
        try {
            \OC::$server->get(\Psr\Log\LoggerInterface::class)->error(
                'UMN shared identity database operation failed: ' . $operation,
                ['app' => 'umn_auth', 'exception' => $exception]
            );
        } catch (\Throwable) {
            error_log('UMN shared identity database operation failed: ' . $operation);
        }
    }
}
