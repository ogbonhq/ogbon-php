<?php

declare(strict_types=1);

namespace Ogbon\Exception;

/** The secret key is missing, revoked or wrong (HTTP 401). */
class AuthenticationException extends OgbonException
{
}
