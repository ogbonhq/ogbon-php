<?php

declare(strict_types=1);

namespace Ogbon\Http;

/** Sends a request and returns the status and body. Swap it to use your own HTTP library or in tests. */
interface HttpClient
{
    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     * @throws \Ogbon\Exception\ConnectionException
     */
    public function post(string $url, array $headers, string $body, float $timeoutSeconds): array;
}
