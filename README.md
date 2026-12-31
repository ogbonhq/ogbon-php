# ogbon-php

Ogbon's server SDK for PHP. It checks the tokens Ogbon's browser and mobile SDKs make, so your server only creates the
account, logs the person in or takes the payment when Ogbon allows it.

- Docs: https://docs.ogbon.com/sdks/php
- PHP 8.1 and later with the curl extension. Laravel middleware included.

## Install

```bash
composer require ogbon/ogbon-php
```

## Check a request

```php
$ogbon = new Ogbon\Ogbon(); // reads OGBON_SECRET_KEY

$verdict = $ogbon->check(
    token: $_SERVER['HTTP_X_OGBON_TOKEN'] ?? null,
    action: 'signup',
    email: $email,
    ip: $_SERVER['REMOTE_ADDR'], // the end user's IP, not your server's
);

if ($verdict->isBlocked()) {
    http_response_code(403);
    exit(json_encode(['error' => 'Sign up could not be completed']));
}
if ($verdict->isChallenged()) {
    askForOneTimeCode($verdict->sessionId);
}
// $verdict->isAllowed(): go ahead
```

`check()` never throws. If the token is missing, or Ogbon doesn't answer within two seconds, you get `challenge` and
`$verdict->fallback` says why. Use `verdict()` if you want exceptions instead.

## Laravel

```php
// bootstrap/app.php
$middleware->alias(['ogbon' => \Ogbon\Laravel\ProtectRequest::class]);

// routes/web.php
Route::post('/signup', SignupController::class)->middleware('ogbon:signup');
Route::post('/login', LoginController::class)->middleware('ogbon:login,next'); // let challenges through

// In the controller
$verdict = $request->attributes->get('ogbon');
```

## Challenges, events and webhooks

```php
$ogbon->reportOutcome($verdict->sessionId, 'passed', kind: 'email_otp', attempts: 1);
$ogbon->reportEvent('login_failed', sessionId: $verdict->sessionId, email: $email);

$event = Ogbon\Webhook::verify(
    file_get_contents('php://input'),
    $_SERVER['HTTP_OGBON_SIGNATURE'] ?? null,
    getenv('OGBON_WEBHOOK_SECRET'),
);
```

## Link the devices behind one attack

Pass `links` with a number that says who someone is, such as a phone, student or application number. Ogbon uses it to find
the other devices in the same attack. The value is scrambled with your secret key before it leaves your server, so Ogbon
can match it but not read it. [Read the guide](https://ogbon.com/docs/guides/linking).

```php
$ogbon->check(token: $token, action: 'signup', email: $email, ip: $ip, links: ['phone' => $phone]);
```

## Testing

With a test secret key (`ogb_sec_test_...`), emails containing `+block@` get `block` and emails containing
`+challenge@` get `challenge`. Everything else gets `allow`.

## Licence

MIT
