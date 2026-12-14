<?php

declare(strict_types=1);

namespace Ogbon\Exception;

/** Too many requests (HTTP 429). */
class RateLimitException extends OgbonException
{
}
