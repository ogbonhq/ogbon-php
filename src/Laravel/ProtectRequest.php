<?php

declare(strict_types=1);

namespace Ogbon\Laravel;

use Closure;
use Ogbon\Ogbon;

/**
 * Laravel middleware that only lets a request through when Ogbon allows it.
 *
 * Register an alias in bootstrap/app.php:
 *
 *     $middleware->alias(['ogbon' => \Ogbon\Laravel\ProtectRequest::class]);
 *
 * Then protect a route with its action:
 *
 *     Route::post('/signup', SignupController::class)->middleware('ogbon:signup');
 *
 * Pass "next" as a second parameter ('ogbon:login,next') to let "challenge" through so the controller can ask for a
 * one-time code. The verdict is on $request->attributes->get('ogbon'). The client is built from OGBON_SECRET_KEY
 * unless you bind Ogbon\Ogbon in the container. Behind a load balancer, configure trusted proxies so $request->ip()
 * is the end user's IP.
 */
class ProtectRequest
{
    public function __construct(private readonly ?Ogbon $ogbon = null)
    {
    }

    /**
     * @param \Illuminate\Http\Request $request
     */
    public function handle($request, Closure $next, string $action = 'request', string $onChallenge = 'reject'): mixed
    {
        $ogbon = $this->ogbon ?? new Ogbon();
        $token = $request->header(Ogbon::TOKEN_HEADER) ?: $request->input('ogbonToken');
        $email = $request->input('email');

        $verdict = $ogbon->check(
            token: is_string($token) ? $token : null,
            action: $action,
            email: is_string($email) ? $email : null,
            ip: $request->ip(),
            path: '/' . ltrim((string) $request->path(), '/'),
        );
        $request->attributes->set('ogbon', $verdict);

        if ($verdict->isAllowed() || ($verdict->isChallenged() && $onChallenge === 'next')) {
            return $next($request);
        }

        return response()->json(
            ['error' => ['code' => 'request_rejected', 'message' => 'Request could not be completed']],
            403,
        );
    }
}
