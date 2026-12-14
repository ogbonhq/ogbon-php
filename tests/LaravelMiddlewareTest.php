<?php

declare(strict_types=1);

namespace Ogbon\Tests;

use Ogbon\Laravel\ProtectRequest;
use Ogbon\Ogbon;
use Ogbon\Tests\Support\FakeOgbon;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/Support/laravel_shim.php';

final class LaravelMiddlewareTest extends TestCase
{
    private FakeOgbon $fake;
    private ProtectRequest $middleware;

    protected function setUp(): void
    {
        $this->fake = new FakeOgbon();
        $this->middleware = new ProtectRequest(new Ogbon(FakeOgbon::SECRET, 'https://api.ogbon.test/v1', httpClient: $this->fake));
    }

    /** @param array<string, string> $input */
    private function request(array $input, ?string $token): \FakeLaravelRequest
    {
        return new \FakeLaravelRequest($input, $token ? ['X-Ogbon-Token' => $token] : [], '102.89.23.4', 'signup');
    }

    public function testAllowsAndPutsTheVerdictOnTheRequest(): void
    {
        $req = $this->request(['email' => 'ada@example.com'], 'otk_1');
        $res = $this->middleware->handle($req, fn ($r) => 'next', 'signup');
        self::assertSame('next', $res);
        self::assertTrue($req->attributes->get('ogbon')->isAllowed());
        self::assertSame(['token' => 'otk_1', 'action' => 'signup', 'email' => 'ada@example.com', 'ip' => '102.89.23.4', 'path' => '/signup'], $this->fake->requests[0]['body']);
    }

    public function testRejectsBlockChallengeAndMissingToken(): void
    {
        foreach ([[['email' => 'a+block@example.com'], 't'], [['email' => 'a+challenge@example.com'], 't'], [['email' => 'ada@example.com'], null]] as [$input, $token]) {
            $res = $this->middleware->handle($this->request($input, $token), fn ($r) => 'next', 'signup');
            self::assertSame(403, $res['status']);
            self::assertSame('request_rejected', $res['data']['error']['code']);
        }
    }

    public function testChallengeNextAndFormToken(): void
    {
        $req = $this->request(['email' => 'a+challenge@example.com', 'ogbonToken' => 'otk_form'], null);
        self::assertSame('next', $this->middleware->handle($req, fn ($r) => 'next', 'login', 'next'));
        self::assertSame('otk_form', $this->fake->requests[0]['body']['token']);
    }
}
