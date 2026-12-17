<?php
declare(strict_types=1);

namespace OCA\UMNCloudSSO\Mount;

use OCA\UserOIDC\Event\ExternalTokenRequestedEvent;
use OC\Files\Mount\MountPoint;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\Config\IMountProvider;
use OCP\Files\Mount\IMountPoint;
use OCP\Files\Storage\IStorageFactory;
use OCP\IUser;
use Psr\Log\LoggerInterface;

final class UMNCloudMountProvider implements IMountProvider {
    public function __construct(
        private IEventDispatcher $events,
        private LoggerInterface $logger,
    ) {
    }

    public function getMountsForUser(IUser $user, IStorageFactory $loader): array {
        if (!class_exists(ExternalTokenRequestedEvent::class)) {
            return [];
        }

        try {
            $event = new ExternalTokenRequestedEvent();
            $this->events->dispatchTyped($event);
            $token = $event->getToken();
            if ($token === null || $token->getAccessToken() === '') {
                return [];
            }

            $mount = new MountPoint(
                UMNCloudDAV::class,
                '/UMN Cloud',
                [
                    'host' => '127.0.0.1:8787',
                    'user' => $user->getUID(),
                    'password' => $token->getAccessToken(),
                    'authType' => 8,
                    'secure' => false,
                    'verify' => true,
                    'root' => '/cloud/webdav/',
                ],
                $loader,
                ['enable_sharing' => true],
                null,
                self::class,
            );
            return [$mount];
        } catch (\Throwable $error) {
            // Never log tokens or exception messages that could contain request data.
            $this->logger->warning('UMN Cloud SSO mount could not obtain the current user token.', [
                'app' => 'umn_cloud_sso',
                'exception_class' => get_class($error),
            ]);
            return [];
        }
    }
}
