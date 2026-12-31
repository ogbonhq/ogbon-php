<?php

declare(strict_types=1);

namespace Ogbon;

use Ogbon\Exception\ApiException;
use Ogbon\Exception\AuthenticationException;
use Ogbon\Exception\ConnectionException;
use Ogbon\Exception\InvalidRequestException;
use Ogbon\Exception\NotFoundException;
use Ogbon\Exception\OgbonException;
use Ogbon\Exception\RateLimitException;
use Ogbon\Exception\TimeoutException;
use Ogbon\Http\CurlHttpClient;
use Ogbon\Http\HttpClient;

/**
 * Ogbon's server client.
 *
 *     $ogbon = new Ogbon\Ogbon(); // reads OGBON_SECRET_KEY
 *     $verdict = $ogbon->check(token: $_SERVER['HTTP_X_OGBON_TOKEN'] ?? null, action: 'signup', email: $email, ip: $ip);
 *     if (!$verdict->isAllowed()) { http_response_code(403); exit; }
 *
 * Docs: https://docs.ogbon.com/sdks/php
 */
final class Ogbon
{
    public const VERSION = '1.1.0';
    public const DEFAULT_BASE_URL = 'https://api.ogbon.com/v1';
    public const DEFAULT_TIMEOUT = 2.0;
    public const TOKEN_HEADER = 'X-Ogbon-Token';

    public const FALLBACK_MISSING_TOKEN = 'missing_token';
    public const FALLBACK_TIMEOUT = 'timeout';
    public const FALLBACK_NETWORK_ERROR = 'network_error';
    public const FALLBACK_SERVER_ERROR = 'server_error';
    public const FALLBACK_INVALID_SECRET_KEY = 'invalid_secret_key';
    public const FALLBACK_INVALID_REQUEST = 'invalid_request';
    public const FALLBACK_RATE_LIMITED = 'rate_limited';
    public const FALLBACK_BAD_RESPONSE = 'bad_response';

    private readonly string $secretKey;
    public readonly string $baseUrl;
    private readonly HttpClient $http;

    public function __construct(
        ?string $secretKey = null,
        ?string $baseUrl = null,
        public readonly float $timeout = self::DEFAULT_TIMEOUT,
        ?HttpClient $httpClient = null,
    ) {
        $key = trim($secretKey ?? (self::env('OGBON_SECRET_KEY') ?? ''));
        if ($key === '') {
            throw new AuthenticationException('Pass your secret key or set OGBON_SECRET_KEY.', 'missing_secret_key');
        }
        if (str_starts_with($key, 'ogb_pub_')) {
            throw new AuthenticationException("That's your public key. The server SDK needs your secret key, which starts with ogb_sec_.", 'invalid_secret_key');
        }
        $this->secretKey = $key;
        $this->baseUrl = rtrim($baseUrl ?? (self::env('OGBON_API_URL') ?? self::DEFAULT_BASE_URL), '/');
        $this->http = $httpClient ?? new CurlHttpClient();
    }

    /**
     * Asks Ogbon for a verdict. Throws an OgbonException if Ogbon can't answer: use check() for the version that
     * never throws and treats a failure as "challenge".
     *
     * @param mixed $params The details being approved, checked against a passkey proof.
     * @param array<string, string|int|null> $links Who the request is about, such as ['phone' => '+234 801 000 0001'] or
     *     ['student_number' => 'ST-113']. Up to five, with names you choose. Ogbon uses them to link the devices behind one
     *     attack. Each value is scrambled with your secret key before it is sent, so Ogbon can match values but never sees them.
     */
    public function verdict(
        ?string $token = null,
        ?string $action = null,
        ?string $email = null,
        ?string $ip = null,
        ?string $path = null,
        ?string $userAgent = null,
        mixed $params = null,
        ?string $cardHash = null,
        array $links = [],
    ): Verdict {
        $body = self::clean([
            'token' => $token,
            'action' => $action,
            'email' => $email,
            'ip' => $ip,
            'path' => $path,
            'user_agent' => $userAgent,
            'params' => $params,
            'card_hash' => $cardHash,
            'links' => $this->scrambleLinks($links),
        ]);

        return Verdict::fromArray($this->post('/protect/verdicts', $body));
    }

    /**
     * Asks Ogbon for a verdict and never throws. With no token (unless $requireToken is false), or when Ogbon
     * doesn't answer within the timeout, the verdict is "challenge" and $verdict->fallback says why.
     */
    public function check(
        ?string $token = null,
        ?string $action = null,
        ?string $email = null,
        ?string $ip = null,
        ?string $path = null,
        ?string $userAgent = null,
        mixed $params = null,
        ?string $cardHash = null,
        bool $requireToken = true,
        array $links = [],
    ): Verdict {
        if ($requireToken && ($token === null || $token === '')) {
            return Verdict::fallbackToChallenge(self::FALLBACK_MISSING_TOKEN);
        }
        try {
            return $this->verdict($token, $action, $email, $ip, $path, $userAgent, $params, $cardHash, $links);
        } catch (OgbonException $e) {
            return Verdict::fallbackToChallenge(self::reasonFor($e));
        }
    }

    /**
     * Scrambles each value with the secret key, so it leaves your server as something Ogbon can match but not read. The
     * same value written two ways, such as "ST-113" and "st-113 ", should match.
     *
     * @param array<string, string|int|null> $links
     * @return array<string, string>|null
     */
    private function scrambleLinks(array $links): ?array
    {
        $out = [];
        foreach ($links as $name => $value) {
            $text = trim((string) preg_replace('/\s+/u', ' ', self::lower((string) $value)));
            if (str_starts_with((string) $name, 'phone') && preg_match('/^[+\d\s().-]+$/', $text)) {
                $text = (string) preg_replace('/[\s().-]/', '', $text);
            }
            if ($text !== '') {
                $out[$name] = hash_hmac('sha256', $text, $this->secretKey);
            }
        }

        return $out ?: null;
    }

    private static function lower(string $text): string
    {
        return function_exists('mb_strtolower') ? mb_strtolower($text, 'UTF-8') : strtolower($text);
    }

    /**
     * Tells Ogbon how a challenge ended: "passed", "failed" or "abandoned".
     *
     * @return array{ok: bool, session_id: string, outcome: string}
     */
    public function reportOutcome(
        string $sessionId,
        string $status,
        ?string $kind = null,
        ?string $outcome = null,
        ?int $attempts = null,
        ?int $elapsedMs = null,
    ): array {
        if ($sessionId === '') {
            throw new InvalidRequestException('Pass the session_id from the verdict.', 'missing_session_id');
        }
        $data = $this->post('/protect/sessions/' . rawurlencode($sessionId) . '/outcome', self::clean([
            'status' => $status,
            'kind' => $kind,
            'outcome' => $outcome,
            'attempts' => $attempts,
            'elapsed_ms' => $elapsedMs,
        ]));

        return [
            'ok' => (bool) ($data['ok'] ?? false),
            'session_id' => (string) ($data['session_id'] ?? $sessionId),
            'outcome' => (string) ($data['outcome'] ?? ''),
        ];
    }

    /**
     * Tells Ogbon what happened after you allowed a request: login_failed, code_wrong, card_tried, card_declined or
     * signup_completed.
     *
     * @return array{ok: bool, event: string}
     */
    public function reportEvent(
        string $event,
        ?string $sessionId = null,
        ?string $deviceId = null,
        ?string $ip = null,
        ?string $email = null,
        ?string $action = null,
        ?string $cardHash = null,
    ): array {
        $data = $this->post('/protect/events', self::clean([
            'event' => $event,
            'session_id' => $sessionId,
            'device_id' => $deviceId,
            'ip' => $ip,
            'email' => $email,
            'action' => $action,
            'card_hash' => $cardHash,
        ]));

        return ['ok' => (bool) ($data['ok'] ?? false), 'event' => (string) ($data['event'] ?? $event)];
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    private function post(string $path, array $body): array
    {
        $json = json_encode($body === [] ? new \stdClass() : $body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $response = $this->http->post($this->baseUrl . $path, [
            'Authorization' => 'Bearer ' . $this->secretKey,
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
            'User-Agent' => 'ogbon-php/' . self::VERSION,
            'X-Ogbon-SDK' => 'php/' . self::VERSION,
        ], $json, $this->timeout);

        $status = $response['status'];
        try {
            $data = json_decode($response['body'], true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            $data = null;
        }

        if ($status >= 200 && $status < 300) {
            if (!is_array($data)) {
                throw new ApiException("Ogbon's answer was not JSON.", 'bad_response', $status);
            }

            return $data;
        }

        $error = is_array($data) && is_array($data['error'] ?? null) ? $data['error'] : [];
        $code = is_string($error['code'] ?? null) ? $error['code'] : 'http_' . $status;
        $message = is_string($error['message'] ?? null) ? $error['message'] : 'Ogbon answered HTTP ' . $status . '.';

        throw match (true) {
            $status === 401, $status === 403 => new AuthenticationException($message, $code, $status),
            $status === 404 => new NotFoundException($message, $code, $status),
            $status === 429 => new RateLimitException($message, $code, $status),
            $status >= 400 && $status < 500 => new InvalidRequestException($message, $code, $status),
            default => new ApiException($message, $code, $status),
        };
    }

    private static function reasonFor(OgbonException $e): string
    {
        return match (true) {
            $e->errorCode === 'bad_response' => self::FALLBACK_BAD_RESPONSE,
            $e instanceof TimeoutException => self::FALLBACK_TIMEOUT,
            $e instanceof ConnectionException => self::FALLBACK_NETWORK_ERROR,
            $e instanceof AuthenticationException => self::FALLBACK_INVALID_SECRET_KEY,
            $e instanceof RateLimitException => self::FALLBACK_RATE_LIMITED,
            $e instanceof InvalidRequestException, $e instanceof NotFoundException => self::FALLBACK_INVALID_REQUEST,
            default => self::FALLBACK_SERVER_ERROR,
        };
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private static function clean(array $data): array
    {
        return array_filter($data, static fn ($v) => $v !== null && $v !== '');
    }

    private static function env(string $name): ?string
    {
        $value = $_ENV[$name] ?? $_SERVER[$name] ?? getenv($name);

        return is_string($value) && $value !== '' ? $value : null;
    }
}
