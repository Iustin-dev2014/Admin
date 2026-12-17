<?php
declare(strict_types=1);

namespace OCA\UMNCloudSSO\Mount;

use OCA\UserOIDC\Event\ExternalTokenRequestedEvent;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Server;

/**
 * Nextcloud's DAV storage already supports RFC 6750 bearer authentication.
 * This subclass supplies a freshly refreshed user_oidc access token whenever
 * the remote WebDAV server rejects the previous short-lived token.
 */
final class UMNCloudDAV extends \OC\Files\Storage\DAV {
    protected function refreshAccessToken(): ?string {
        if (!class_exists(ExternalTokenRequestedEvent::class)) {
            return null;
        }

        try {
            $event = new ExternalTokenRequestedEvent();
            Server::get(IEventDispatcher::class)->dispatchTyped($event);
            $token = $event->getToken();
            if ($token === null) {
                return null;
            }

            $accessToken = $token->getAccessToken();
            if (!is_string($accessToken) || $accessToken === '') {
                return null;
            }

            $this->bearerToken = $accessToken;
            $this->password = $accessToken;
            return $accessToken;
        } catch (\Throwable) {
            return null;
        }
    }
}
