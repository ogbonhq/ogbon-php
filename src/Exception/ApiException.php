<?php

declare(strict_types=1);

namespace Ogbon\Exception;

/** Ogbon had a problem (HTTP 5xx) or sent something that wasn't JSON. */
class ApiException extends OgbonException
{
}
