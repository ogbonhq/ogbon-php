<?php

declare(strict_types=1);

namespace Ogbon\Tests;

use Ogbon\Exception\AuthenticationException;
use Ogbon\Exception\TimeoutException;
use Ogbon\Ogbon;
use Ogbon\Tests\Support\FakeOgbon;
use PHPUnit\Framework\TestCase;

/** Talks to the fake Ogbon over real HTTP with curl, through PHP's built-in server. */
final class CurlHttpClientTest extends TestCase
{
    /** @var resource|null */
    private static $server = null;
    private static string $url = '';

    public static function setUpBeforeClass(): void
    {
        $port = random_int(20000, 40000);
        self::$url = "http://127.0.0.1:{$port}";
        self::$server = proc_open(
            [PHP_BINARY, '-S', "127.0.0.1:{$port}", __DIR__ . '/Support/server.php'],
            [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes,
        );
        for ($i = 0; $i < 50; $i++) {
            if (@fsockopen('127.0.0.1', $port)) {
                return;
            }
            usleep(100_000);
        }
        self::fail('the test server did not start');
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$server) {
            proc_terminate(self::$server);
        }
    }

    public function testVerdictOverHttp(): void
    {
        $ogbon = new Ogbon(FakeOgbon::SECRET, self::$url . '/v1');
        self::assertTrue($ogbon->verdict(token: 't', action: 'signup', email: 'ada@example.com')->isAllowed());
        self::assertTrue($ogbon->check(token: 't', email: 'a+block@example.com')->isBlocked());
    }

    public function testErrorsOverHttp(): void
    {
        $bad = new Ogbon('ogb_sec_test_wrong', self::$url . '/v1');
        try {
            $bad->verdict(token: 't');
            self::fail('expected an exception');
        } catch (AuthenticationException $e) {
            self::assertSame(401, $e->status);
        }
        $offline = new Ogbon(FakeOgbon::SECRET, 'http://127.0.0.1:1/v1');
        self::assertSame('network_error', $offline->check(token: 't')->fallback);
    }

    public function testTimeoutOverHttp(): void
    {
        $slow = new Ogbon(FakeOgbon::SECRET, self::$url . '/v1', timeout: 0.2, httpClient: new SlowPath(self::$url));
        $start = microtime(true);
        self::assertSame('timeout', $slow->check(token: 't')->fallback);
        self::assertLessThan(0.9, microtime(true) - $start);
        $this->expectException(TimeoutException::class);
        $slow->verdict(token: 't');
    }
}

/** Sends every request to the fake with ?sleep=1000 so it answers after a second. */
final class SlowPath implements \Ogbon\Http\HttpClient
{
    public function __construct(private readonly string $base)
    {
    }

    public function post(string $url, array $headers, string $body, float $timeoutSeconds): array
    {
        return (new \Ogbon\Http\CurlHttpClient())->post($this->base . '/v1/protect/verdicts?sleep=1000', $headers, $body, $timeoutSeconds);
    }
}
