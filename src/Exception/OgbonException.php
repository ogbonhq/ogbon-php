<?php

declare(strict_types=1);

namespace Ogbon\Exception;

/** Base class for every error the SDK throws. */
class OgbonException extends \RuntimeException
{
    public function __construct(
        string $message,
        public readonly string $errorCode = 'error',
        public readonly ?int $status = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $status ?? 0, $previous);
    }
}
