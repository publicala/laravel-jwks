<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use UnexpectedValueException;

final class InvalidToken extends UnexpectedValueException
{
    public function __construct(string $message, public readonly InvalidTokenReason $reason)
    {
        parent::__construct($message);
    }
}
