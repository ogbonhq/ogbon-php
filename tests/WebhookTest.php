<?php

declare(strict_types=1);

namespace Ogbon\Tests;

use Ogbon\Exception\SignatureVerificationException;
use Ogbon\Webhook;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class WebhookTest extends TestCase
{
    private const SECRET = 'whsec_testsecret';
    private const BODY = '{"id":"evt_1","type":"session.blocked","created_at":"2026-12-14T10:00:00Z","data":{"session_id":"ses_1"}}';

    private static function sign(int $t, string $body = self::BODY, string $secret = self::SECRET): string
    {
        return "t={$t},v1=" . hash_hmac('sha256', "{$t}.{$body}", $secret);
    }

    public function testAcceptsARealSignature(): void
    {
        $event = Webhook::verify(self::BODY, self::sign(time()), self::SECRET);
        self::assertSame('session.blocked', $event['type']);
        self::assertSame('ses_1', $event['data']['session_id']);
    }

    /** @return array<string, array{string, ?string, string, string}> */
    public static function badWebhooks(): array
    {
        return [
            'changed body' => [self::BODY . ' ', null, self::SECRET, 'invalid_signature'],
            'wrong secret' => [self::BODY, null, 'whsec_other', 'invalid_signature'],
            'malformed' => [self::BODY, 'garbage', self::SECRET, 'malformed_signature'],
            'missing' => [self::BODY, '', self::SECRET, 'missing_signature'],
        ];
    }

    #[DataProvider('badWebhooks')]
    public function testRefusesBadWebhooks(string $body, ?string $header, string $secret, string $code): void
    {
        try {
            Webhook::verify($body, $header ?? self::sign(time()), $secret);
            self::fail('expected an exception');
        } catch (SignatureVerificationException $e) {
            self::assertSame($code, $e->errorCode);
        }
    }

    public function testRefusesOldWebhooksUnlessToleranceIsZero(): void
    {
        $old = self::sign(time() - 301);
        self::assertSame('evt_1', Webhook::verify(self::BODY, $old, self::SECRET, 0)['id']);
        $this->expectExceptionMessage('too old');
        Webhook::verify(self::BODY, $old, self::SECRET);
    }
}
