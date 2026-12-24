<?php

declare(strict_types=1);

namespace Publicala\Jwks;

/** @internal */
final class Profile
{
    public const int MAX_KEYS = 32;

    public const int MAX_LIFETIME = 86400;

    public const int MAX_TOKEN_BYTES = 16384;
}
