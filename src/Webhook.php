<?php

declare(strict_types=1);

namespace Ogbon;

use Ogbon\Exception\SignatureVerificationException;

/**
 * Checks that a webhook came from Ogbon. Ogbon signs each one with your endpoint's signing secret (whsec_...):
 * Ogbon-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "t.body">
 */
final class Webhook
{
    public const SIGNATURE_HEADER = 'Ogbon-Signature';
    public const DEFAULT_TOLERANCE = 300;

    public static function computeSignature(string $secret, int $timestamp, string $payload): string
    {
        return hash_hmac('sha256', $timestamp . '.' . $payload, $secret);
    }

    /**
     * Returns the event if the signature matches. Pass the raw body (file_get_contents('php://input') or
     * $request->getContent()), the Ogbon-Signature header and the signing secret. A tolerance of 0 turns the age
     * check off.
     *
     * @return array{id: string, type: string, created_at: string, data: array<string, mixed>}
     */
    public static function verify(string $payload, ?string $signatureHeader, string $secret, int $tolerance = self::DEFAULT_TOLERANCE, ?int $now = null): array
    {
        if ($secret === '') {
            throw new SignatureVerificationException('Pass your webhook signing secret.', 'missing_secret');
        }
        if ($signatureHeader === null || $signatureHeader === '') {
            throw new SignatureVerificationException('The Ogbon-Signature header is missing.', 'missing_signature');
        }

        $timestamp = null;
        $signatures = [];
        foreach (explode(',', $signatureHeader) as $part) {
            $pieces = explode('=', $part, 2);
            if (count($pieces) !== 2) {
                continue;
            }
            [$key, $value] = array_map('trim', $pieces);
            if ($key === 't' && ctype_digit($value)) {
                $timestamp = (int) $value;
            } elseif ($key === 'v1') {
                $signatures[] = strtolower($value);
            }
        }
        if ($timestamp === null || $signatures === []) {
            throw new SignatureVerificationException('The Ogbon-Signature header is not in the form t=...,v1=...', 'malformed_signature');
        }

        $now ??= time();
        if ($tolerance > 0 && abs($now - $timestamp) > $tolerance) {
            throw new SignatureVerificationException("The webhook is too old. Check your server's clock.", 'timestamp_out_of_range');
        }

        $expected = self::computeSignature($secret, $timestamp, $payload);
        $matched = false;
        foreach ($signatures as $signature) {
            if (hash_equals($expected, $signature)) {
                $matched = true;
            }
        }
        if (!$matched) {
            throw new SignatureVerificationException("The webhook signature doesn't match. Check the signing secret and that the body is raw.", 'invalid_signature');
        }

        try {
            $event = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new SignatureVerificationException('The webhook body is not JSON.', 'invalid_body', null, $e);
        }
        if (!is_array($event)) {
            throw new SignatureVerificationException('The webhook body is not a JSON object.', 'invalid_body');
        }

        /** @var array{id: string, type: string, created_at: string, data: array<string, mixed>} $event */
        return $event;
    }
}
