<?php
declare(strict_types=1);

namespace OCA\UMNAuth\Controller;

use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\Http\Client\IClientService;
use OCP\IRequest;
use OCP\IUserSession;
use OCP\Util;

final class CacheProgressController extends Controller {
    public function __construct(
        string $appName,
        IRequest $request,
        private IUserSession $userSession,
        private IClientService $clientService,
    ) {
        parent::__construct($appName, $request);
    }

    #[NoAdminRequired]
    public function latest(): JSONResponse {
        try {
            $user = $this->userSession->getUser();
            if ($user === null) {
                return new JSONResponse(['ok' => false, 'error' => 'authentication_required'], 401);
            }

            // Filesystem bootstrap is handled once by PostLoginListener after
            // external-mount credentials are registered. Progress polling is
            // read-only and must never mutate or initialize a user's filesystem.

            $tokenPath = '/run/umn-cloud-cache-bridge.token';
            $token = @file_get_contents($tokenPath);
            if (!is_string($token) || trim($token) === '') {
                return new JSONResponse(['ok' => false, 'error' => 'cache_status_secret_unavailable'], 503);
            }

            // The Admin API deliberately binds to its Tailscale IPv4, not
            // 127.0.0.1. Nextcloud shares the host network namespace, but the
            // loopback address is not a listener; using it made every progress
            // lookup fail after an otherwise successful WebDAV upload.
            $adminIp = trim((string)getenv('UMN_ADMIN_TAILSCALE_IP'));
            if ($adminIp === '' || filter_var($adminIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                Util::writeLog($this->appName, 'UMN Admin Tailscale IPv4 is unavailable for cache progress.', Util::ERROR);
                return new JSONResponse(['ok' => false, 'error' => 'admin_cache_listener_unavailable'], 503);
            }

            // Use Nextcloud's HTTP client abstraction rather than PHP curl_*.
            $url = 'http://' . $adminIp . ':8787/cloud/internal/cache/latest?username='
                . rawurlencode($user->getUID());
            $response = $this->clientService->newClient()->get($url, [
                'timeout' => 7,
                'connect_timeout' => 2,
                'allow_redirects' => false,
                'http_errors' => false,
                'headers' => [
                    'Authorization' => 'Bearer ' . trim($token),
                    'Accept' => 'application/json',
                ],
            ]);

            $status = $response->getStatusCode();
            $body = $response->getBody();
            if ($status < 200 || $status >= 300) {
                Util::writeLog(
                    $this->appName,
                    'UMN Cloud cache progress upstream returned HTTP ' . $status . ' for user ' . $user->getUID(),
                    Util::WARN
                );
                return new JSONResponse([
                    'ok' => false,
                    'error' => 'cache_snapshot_status_unavailable',
                    'upstream_status' => $status,
                ], 503);
            }

            $payload = json_decode($body, true);
            if (!is_array($payload)) {
                Util::writeLog($this->appName, 'UMN Cloud cache progress upstream returned invalid JSON.', Util::WARN);
                return new JSONResponse(['ok' => false, 'error' => 'invalid_cache_status_response'], 503);
            }

            return new JSONResponse($payload);
        } catch (\Throwable $error) {
            Util::writeLog(
                $this->appName,
                'UMN Cloud cache progress controller failed: ' . get_class($error) . ': ' . $error->getMessage(),
                Util::ERROR
            );
            // An optional cache bridge outage must not turn a successful
            // WebDAV upload into a failed operation in the Files interface.
            return new JSONResponse([
                'ok' => true,
                'job' => [
                    'status' => 'failed',
                    'error' => 'Cache progress is temporarily unavailable; the file remains saved.',
                ],
            ], 200);
        }
    }
}
