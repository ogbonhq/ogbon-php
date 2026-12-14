<?php

declare(strict_types=1);

namespace Ogbon\Tests\Support;

use Ogbon\Exception\ConnectionException;
use Ogbon\Http\HttpClient;

/** Answers like api.ogbon.com's verdict, outcome and events endpoints, including test-key mode. */
final class FakeOgbon implements HttpClient
{
    public const SECRET = 'ogb_sec_test_abcdefghijklmnopqrstuvwx';

    /** @var list<array{url: string, headers: array<string, string>, body: array<string, mixed>}> */
    public array $requests = [];
    public ?int $failWith = null;
    public ?ConnectionException $throw = null;
    public ?string $rawBody = null;

    public function post(string $url, array $headers, string $body, float $timeoutSeconds): array
    {
        $decoded = json_decode($body, true) ?: [];
        $this->requests[] = ['url' => $url, 'headers' => $headers, 'body' => $decoded];
        if ($this->throw) {
            throw $this->throw;
        }
        if ($this->rawBody !== null) {
            return ['status' => 200, 'body' => $this->rawBody];
        }

        return self::answer((string) parse_url($url, PHP_URL_PATH), $headers['Authorization'] ?? '', $decoded, $this->failWith);
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, body: string}
     */
    public static function answer(string $path, string $auth, array $body, ?int $failWith = null): array
    {
        $send = static fn (int $status, array $data): array => ['status' => $status, 'body' => json_encode($data)];
        if ($failWith) {
            return $send($failWith, ['error' => ['code' => 'internal', 'message' => 'Something went wrong.']]);
        }
        if ($auth !== 'Bearer ' . self::SECRET) {
            return $send(401, ['error' => ['code' => 'invalid_secret_key', 'message' => 'Invalid, revoked, or expired secret key.']]);
        }
        $email = (string) ($body['email'] ?? '');
        if ($path === '/v1/protect/verdicts') {
            if (str_contains($email, '+block@')) {
                return $send(200, ['verdict' => 'block', 'session_id' => 'ses_test_b', 'who' => 'bot', 'rule' => null, 'signals' => [['key' => 'throwaway', 'level' => 'high']]]);
            }
            if (str_contains($email, '+challenge@')) {
                return $send(200, ['verdict' => 'challenge', 'session_id' => 'ses_test_c', 'who' => 'person', 'rule' => null, 'signals' => []]);
            }

            return $send(200, ['verdict' => 'allow', 'session_id' => 'ses_test_a', 'device_id' => 'dev_test_a', 'who' => 'person', 'action' => $body['action'] ?? 'request', 'platform' => 'web', 'trust_tier' => 'wasm-verified', 'rule' => null, 'signals' => [], 'uv_verified' => false]);
        }
        if (preg_match('#^/v1/protect/sessions/([^/]+)/outcome$#', $path, $m)) {
            if (!in_array($body['status'] ?? null, ['passed', 'failed', 'abandoned'], true)) {
                return $send(400, ['error' => ['code' => 'invalid_status', 'message' => 'Bad status.']]);
            }
            if ($m[1] === 'ses_missing') {
                return $send(404, ['error' => ['code' => 'not_found', 'message' => 'Session not found.']]);
            }

            return $send(200, ['ok' => true, 'session_id' => rawurldecode($m[1]), 'outcome' => 'Passed with an email code']);
        }
        if ($path === '/v1/protect/events') {
            if (!in_array($body['event'] ?? null, ['login_failed', 'code_wrong', 'card_tried', 'card_declined', 'signup_completed'], true)) {
                return $send(400, ['error' => ['code' => 'invalid_event', 'message' => 'Unknown event.']]);
            }

            return $send(200, ['ok' => true, 'event' => $body['event']]);
        }

        return $send(404, ['error' => ['code' => 'not_found', 'message' => 'Not an endpoint.']]);
    }
}
