<?php
declare(strict_types=1);

namespace OCA\UMNAuth\Controller;

use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\IUserSession;

final class CacheProgressController extends Controller {
    public function __construct(
        string $appName,
        IRequest $request,
        private IUserSession $userSession,
    ) {
        parent::__construct($appName, $request);
    }

    #[NoAdminRequired]
    public function latest(): JSONResponse {
        $user = $this->userSession->getUser();
        if ($user === null) {
            return new JSONResponse(['ok' => false, 'error' => 'authentication_required'], 401);
        }

        $tokenPath = '/run/umn/umn-cloud-cache-bridge.token';
        $token = @file_get_contents($tokenPath);
        if (!is_string($token) || trim($token) === '') {
            return new JSONResponse(['ok' => false, 'error' => 'cache_status_secret_unavailable'], 503);
        }

        $url = 'http://127.0.0.1:8787/cloud/internal/cache/latest?username='
            . rawurlencode($user->getUID());
        $handle = curl_init($url);
        if ($handle === false) {
            return new JSONResponse(['ok' => false, 'error' => 'cache_status_client_unavailable'], 503);
        }

        curl_setopt_array($handle, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . trim($token),
                'Accept: application/json',
            ],
        ]);
        $body = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_error($handle);
        curl_close($handle);

        if (!is_string($body) || $status < 200 || $status >= 300) {
            return new JSONResponse([
                'ok' => false,
                'error' => 'cache_snapshot_status_unavailable',
                'detail' => substr($error, 0, 180),
            ], 503);
        }

        $payload = json_decode($body, true);
        if (!is_array($payload)) {
            return new JSONResponse(['ok' => false, 'error' => 'invalid_cache_status_response'], 503);
        }

        return new JSONResponse($payload);
    }
}
