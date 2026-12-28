<?php
declare(strict_types=1);

namespace OCA\UMNAuth\Listener;

use OCA\UMNAuth\UserBackend;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\User\Events\PostLoginEvent;

/**
 * Initialize the UMN root storage after the login-credentials listener has
 * persisted the password and files_external has registered the root mount.
 *
 * @implements IEventListener<PostLoginEvent>
 */
final class PostLoginListener implements IEventListener {
    public function handle(Event $event): void {
        if (!$event instanceof PostLoginEvent) {
            return;
        }

        (new UserBackend())->initializeFirstLogin($event->getUser()->getUID());
    }
}
