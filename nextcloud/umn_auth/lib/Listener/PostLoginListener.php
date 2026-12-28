<?php
declare(strict_types=1);

namespace OCA\\UMNAuth\\Listener;

use OCA\\UMNAuth\\UserBackend;
use OCP\\EventDispatcher\\Event;
use OCP\\EventDispatcher\\IEventListener;
use OCP\\User\\Events\\UserLoggedInEvent;

/**
 * Initialize the shared UMN root storage only after the login-credentials
 * backend has received the successful login event.
 *
 * @implements IEventListener<UserLoggedInEvent>
 */
final class PostLoginListener implements IEventListener {
    public function handle(Event $event): void {
        if (!$event instanceof UserLoggedInEvent) {
            return;
        }

        (new UserBackend())->initializeFirstLogin($event->getUser()->getUID());
    }
}
