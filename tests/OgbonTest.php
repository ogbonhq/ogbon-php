<?php

declare(strict_types=1);

namespace Ogbon\Tests;

use Ogbon\Exception\AuthenticationException;
use Ogbon\Exception\ConnectionException;
use Ogbon\Exception\InvalidRequestException;
use Ogbon\Exception\NotFoundException;
use Ogbon\Exception\TimeoutException;
use Ogbon\Ogbon;
use Ogbon\Tests\Support\FakeOgbon;
use PHPUnit\Framework\TestCase;

final class OgbonTest extends TestCase
{
    private FakeOgbon $fake;
    private Ogbon $ogbon;

    protected function setUp(): void
    {
        $this->fake = new FakeOgbon();
        $this->ogbon = new Ogbon(FakeOgbon::SECRET, 'https://api.ogbon.test/v1', httpClient: $this->fake);
    }

    public function testNeedsASecretKey(): void
    {
        putenv('OGBON_SECRET_KEY');
        unset($_ENV['OGBON_SECRET_KEY'], $_SERVER['OGBON_SECRET_KEY']);
        try {
            new Ogbon();
            self::fail('expected an exception');
        } catch (AuthenticationException $e) {
            self::assertSame('missing_secret_key', $e->errorCode);
        }
        $this->expectExceptionMessage('public key');
        new Ogbon('ogb_pub_live_x');
    }

    public function testReadsTheKeyFromTheEnvironment(): void
    {
        putenv('OGBON_SECRET_KEY=' . FakeOgbon::SECRET);
        self::assertSame('https://api.ogbon.com/v1', (new Ogbon())->baseUrl);
        putenv('OGBON_SECRET_KEY');
    }

    public function testVerdictSendsTheRequestAndMapsTheAnswer(): void
    {
        $v = $this->ogbon->verdict(token: 'otk_1', action: 'signup', email: 'ada@example.com', ip: '102.89.23.4', cardHash: '');
        self::assertTrue($v->isAllowed());
        self::assertSame(['ses_test_a', 'dev_test_a', 'person', 'signup', 'wasm-verified', false], [$v->sessionId, $v->deviceId, $v->who, $v->action, $v->trustTier, $v->uvVerified]);
        self::assertSame('ses_test_a', $v->raw['session_id']);
        $req = $this->fake->requests[0];
        self::assertSame('https://api.ogbon.test/v1/protect/verdicts', $req['url']);
        self::assertSame('Bearer ' . FakeOgbon::SECRET, $req['headers']['Authorization']);
        self::assertStringStartsWith('ogbon-php/', $req['headers']['User-Agent']);
        self::assertSame(['token' => 'otk_1', 'action' => 'signup', 'email' => 'ada@example.com', 'ip' => '102.89.23.4'], $req['body']);
    }

    public function testLinksAreScrambledBeforeTheyLeaveTheServer(): void
    {
        $this->ogbon->verdict(token: 'otk_1', links: ['phone' => '+234 (801) 000-0001', 'student_number' => " ST-113  É ", 'promo_code' => '', 'company' => null]);
        self::assertSame(['token' => 'otk_1', 'links' => ['phone' => 'ab9fbad1473659f0e8dd42c06cd67ce0a32e160a118f26df2d626f57824de9e2', 'student_number' => 'dbfc7e51662cb7ec22debbc33179a40ca5213dc9bd9ee3715712b1014fd39bc5']], $this->fake->requests[0]['body']);
        $this->ogbon->check(token: 'otk_1', links: ['phone' => null]);
        self::assertSame(['token' => 'otk_1'], $this->fake->requests[1]['body']);
    }

    public function testTestEmailsGiveBlockAndChallenge(): void
    {
        $blocked = $this->ogbon->verdict(token: 't', email: 'a+block@example.com');
        self::assertTrue($blocked->isBlocked());
        self::assertSame('throwaway', $blocked->signals[0]['key']);
        self::assertTrue($this->ogbon->verdict(token: 't', email: 'a+challenge@example.com')->isChallenged());
    }

    public function testVerdictThrowsTypedErrors(): void
    {
        $bad = new Ogbon('ogb_sec_test_wrong', 'https://api.ogbon.test/v1', httpClient: $this->fake);
        try {
            $bad->verdict(token: 't');
            self::fail('expected an exception');
        } catch (AuthenticationException $e) {
            self::assertSame(['invalid_secret_key', 401], [$e->errorCode, $e->status]);
        }
        $this->fake->throw = new TimeoutException('slow', 'timeout');
        $this->expectException(TimeoutException::class);
        $this->ogbon->verdict(token: 't');
    }

    public function testCheckNeverThrows(): void
    {
        $v = $this->ogbon->check(action: 'login');
        self::assertSame(['challenge', 'missing_token'], [$v->verdict, $v->fallback]);
        self::assertSame([], $this->fake->requests);

        self::assertTrue($this->ogbon->check(action: 'api', ip: '1.2.3.4', requireToken: false)->isAllowed());
        self::assertSame(['action' => 'api', 'ip' => '1.2.3.4'], $this->fake->requests[0]['body']);

        $this->fake->failWith = 503;
        self::assertSame('server_error', $this->ogbon->check(token: 't')->fallback);
        $this->fake->failWith = null;

        $this->fake->throw = new TimeoutException('slow', 'timeout');
        self::assertSame('timeout', $this->ogbon->check(token: 't')->fallback);
        $this->fake->throw = new ConnectionException('down', 'network_error');
        self::assertSame('network_error', $this->ogbon->check(token: 't')->fallback);
        $this->fake->throw = null;

        $this->fake->rawBody = '{"hi":1}';
        self::assertSame('bad_response', $this->ogbon->check(token: 't')->fallback);
        $this->fake->rawBody = 'not json';
        self::assertSame('bad_response', $this->ogbon->check(token: 't')->fallback);
        $this->fake->rawBody = null;

        $bad = new Ogbon('ogb_sec_test_wrong', 'https://api.ogbon.test/v1', httpClient: $this->fake);
        self::assertSame('invalid_secret_key', $bad->check(token: 't')->fallback);
    }

    public function testReportOutcomeAndEvent(): void
    {
        $res = $this->ogbon->reportOutcome('ses_test_c', 'passed', kind: 'email_otp', attempts: 2, elapsedMs: 8400);
        self::assertSame(['ok' => true, 'session_id' => 'ses_test_c', 'outcome' => 'Passed with an email code'], $res);
        self::assertSame('https://api.ogbon.test/v1/protect/sessions/ses_test_c/outcome', $this->fake->requests[0]['url']);
        self::assertSame(['status' => 'passed', 'kind' => 'email_otp', 'attempts' => 2, 'elapsed_ms' => 8400], $this->fake->requests[0]['body']);

        self::assertSame(['ok' => true, 'event' => 'login_failed'], $this->ogbon->reportEvent('login_failed', sessionId: 'ses_1', email: 'ada@example.com'));
        self::assertSame(['event' => 'login_failed', 'session_id' => 'ses_1', 'email' => 'ada@example.com'], $this->fake->requests[1]['body']);

        try {
            $this->ogbon->reportOutcome('ses_missing', 'failed');
            self::fail('expected not found');
        } catch (NotFoundException) {
        }
        try {
            $this->ogbon->reportEvent('nope');
            self::fail('expected invalid');
        } catch (InvalidRequestException) {
        }
        $this->expectException(InvalidRequestException::class);
        $this->ogbon->reportOutcome('ses_1', 'maybe');
    }
}
