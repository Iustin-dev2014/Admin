<?php
declare(strict_types=1);

namespace OCA\\UMNAuth\\Controller;

use OCP\\AppFramework\\Controller;
use OCP\\AppFramework\\Http\\Attribute\\NoAdminRequired;
use OCP\\AppFramework\\Http\\JSONResponse;
use OCP\\Http\\Client\\IClientService;
use OCP\\IRequest;
use OCP\\IUserSession;
use OCP\\Util;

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

            $tokenPath = '/run/umn-cloud-cache-bridge.token';
            $token = @file_get_contents($tokenPath);
            if (!is_string($token) || trim($token) === '') {
                return new JSONResponse(['ok' => false, 'error' => 'cache_status_secret_unavailable'], 503);
            }

            // Use Nextcloud's HTTP client abstraction rather than calling PHP
            // curl_* functions directly. This avoids fatal errors on images
            // where the cURL extension is not loaded in the Apache container.
            $url = 'http://127.0.0.1:8787/cloud/internal/cache/latest?username='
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
        } catch (\\Throwable $error) {
            Util::writeLog(
                $this->appName,
                'UMN Cloud cache progress controller failed: ' . get_class($error) . ': ' . $error->getMessage(),
                Util::ERROR
            );
            return new JSONResponse([
                'ok' => false,
                'error' => 'cache_progress_temporarily_unavailable',
            ], 503);
        }
    }
}
