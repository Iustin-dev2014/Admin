<?php
declare(strict_types=1);

namespace OCA\UMNAuth\Listener;

use OCA\Files_External\Lib\Auth\Password\LoginCredentials;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\Security\ICredentialsManager;
use OCP\User\Events\PostLoginEvent;
use Psr\Log\LoggerInterface;

/**
 * Save UMN browser-login credentials before files_external builds its
 * password::logincredentials root mount for PostLoginEvent.
 *
 * @implements IEventListener<PostLoginEvent>
 */
final class LoginCredentialsListener implements IEventListener {
    public function __construct(
        private ICredentialsManager $credentialsManager,
        private LoggerInterface $logger,
    ) {
    }

    public function handle(Event $event): void {
        if (!$event instanceof PostLoginEvent || $event->isTokenLogin()) {
            return;
        }

        $password = $event->getPassword();
        if ($password === '') {
            return;
        }

        $uid = $event->getUser()->getUID();
        try {
            // ICredentialsManager encrypts this record at rest. This is the
            // exact identifier consumed by files_external's LoginCredentials.
            $this->credentialsManager->store(
                $uid,
                LoginCredentials::CREDENTIALS_IDENTIFIER,
                [
                    'user' => $event->getLoginName(),
                    'password' => $password,
                ],
            );
        } catch (\Throwable $error) {
            $this->logger->error(
                'UMN Shared Identity could not persist encrypted login credentials for the root WebDAV mount.',
                ['app' => 'umn_auth', 'uid' => $uid, 'exception' => $error],
            );
        }
    }
}
