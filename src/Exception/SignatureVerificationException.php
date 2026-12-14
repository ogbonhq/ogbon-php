<?php

declare(strict_types=1);

namespace Ogbon\Exception;

/** A webhook's signature didn't match, or it was too old. */
class SignatureVerificationException extends OgbonException
{
}
