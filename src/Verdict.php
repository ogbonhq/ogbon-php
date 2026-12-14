<?php

declare(strict_types=1);

namespace Ogbon;

use Ogbon\Exception\ApiException;

/** What Ogbon decided about a request. */
final class Verdict
{
    public const ALLOW = 'allow';
    public const CHALLENGE = 'challenge';
    public const BLOCK = 'block';

    /**
     * @param list<array{key: string, level: string}> $signals
     * @param array{id: string, name: string}|null $rule
     * @param array<string, mixed>|null $challenge
     * @param array<string, mixed> $raw
     */
    public function __construct(
        /** "allow" (go ahead), "challenge" (ask for a one-time code or passkey first) or "block" (stop). */
        public readonly string $verdict,
        public readonly ?string $sessionId = null,
        public readonly ?string $deviceId = null,
        /** person, bot, ai_agent or verified_agent. */
        public readonly ?string $who = null,
        public readonly ?string $action = null,
        public readonly ?string $platform = null,
        public readonly ?string $trustTier = null,
        public readonly ?array $rule = null,
        public readonly array $signals = [],
        public readonly mixed $emailDomain = null,
        public readonly ?array $challenge = null,
        /** True when the person confirmed this action with a passkey or device biometric. */
        public readonly ?bool $uvVerified = null,
        public readonly ?string $provenance = null,
        public readonly ?string $hardwareKeyId = null,
        public readonly ?string $intentReceipt = null,
        public readonly mixed $intentChain = null,
        /** True when your plan's monthly sessions are used up. Ogbon then allows everything without checking it. */
        public readonly ?bool $quotaExceeded = null,
        /** Set by Ogbon::check() when Ogbon couldn't be asked and the verdict is the safe default, "challenge". */
        public readonly ?string $fallback = null,
        /** The answer as Ogbon sent it. */
        public readonly array $raw = [],
    ) {
    }

    public function isAllowed(): bool
    {
        return $this->verdict === self::ALLOW;
    }

    public function isChallenged(): bool
    {
        return $this->verdict === self::CHALLENGE;
    }

    public function isBlocked(): bool
    {
        return $this->verdict === self::BLOCK;
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        $verdict = $data['verdict'] ?? null;
        if (!in_array($verdict, [self::ALLOW, self::CHALLENGE, self::BLOCK], true)) {
            throw new ApiException("Ogbon's answer had no verdict.", 'bad_response');
        }
        $str = static fn (string $k): ?string => isset($data[$k]) && is_scalar($data[$k]) ? (string) $data[$k] : null;
        $bool = static fn (string $k): ?bool => isset($data[$k]) ? (bool) $data[$k] : null;

        return new self(
            verdict: $verdict,
            sessionId: $str('session_id'),
            deviceId: $str('device_id'),
            who: $str('who'),
            action: $str('action'),
            platform: $str('platform'),
            trustTier: $str('trust_tier'),
            rule: is_array($data['rule'] ?? null) ? $data['rule'] : null,
            signals: is_array($data['signals'] ?? null) ? array_values($data['signals']) : [],
            emailDomain: $data['email_domain'] ?? null,
            challenge: is_array($data['challenge'] ?? null) ? $data['challenge'] : null,
            uvVerified: $bool('uv_verified'),
            provenance: $str('provenance'),
            hardwareKeyId: $str('hardware_key_id'),
            intentReceipt: $str('intent_receipt'),
            intentChain: $data['intent_chain'] ?? null,
            quotaExceeded: $bool('quota_exceeded'),
            raw: $data,
        );
    }

    public static function fallbackToChallenge(string $reason): self
    {
        return new self(verdict: self::CHALLENGE, fallback: $reason);
    }
}
