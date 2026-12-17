<?php
declare(strict_types=1);

namespace OCA\UMNCloudSSO\AppInfo;

use OCA\UMNCloudSSO\Mount\UMNCloudMountProvider;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\Files\Config\IMountProviderCollection;

final class Application extends App implements IBootstrap {
    public function __construct(array $urlParams = []) {
        parent::__construct('umn_cloud_sso', $urlParams);
    }

    public function register(IRegistrationContext $context): void {
    }

    public function boot(IBootContext $context): void {
        $context->injectFn(static function (
            IMountProviderCollection $mounts,
            UMNCloudMountProvider $provider
        ): void {
            $mounts->registerProvider($provider);
        });
    }
}
