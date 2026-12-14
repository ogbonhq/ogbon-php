<?php

declare(strict_types=1);

namespace Ogbon\Http;

use Ogbon\Exception\ConnectionException;
use Ogbon\Exception\TimeoutException;

final class CurlHttpClient implements HttpClient
{
    public function post(string $url, array $headers, string $body, float $timeoutSeconds): array
    {
        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }
        $ch = curl_init($url);
        if ($ch === false) {
            throw new ConnectionException('Could not start curl.', 'network_error');
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT_MS => (int) round($timeoutSeconds * 1000),
            CURLOPT_CONNECTTIMEOUT_MS => (int) round($timeoutSeconds * 1000),
            CURLOPT_NOSIGNAL => true,
            CURLOPT_FOLLOWLOCATION => false,
        ]);
        $response = curl_exec($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        if ($errno === CURLE_OPERATION_TIMEDOUT) {
            throw new TimeoutException(sprintf("Ogbon didn't answer within %s seconds.", $timeoutSeconds), 'timeout');
        }
        if ($errno !== 0 || !is_string($response)) {
            throw new ConnectionException('Could not reach Ogbon: ' . $error, 'network_error');
        }

        return ['status' => $status, 'body' => $response];
    }
}
