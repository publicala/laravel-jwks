<?php

declare(strict_types=1);

namespace Publicala\Jwks;

enum InvalidTokenReason: string
{
    case Malformed = 'malformed';
    case UnexpectedHeader = 'unexpected_header';
    case UnknownKey = 'unknown_key';
    case InvalidSignature = 'invalid_signature';
    case UnexpectedIssuer = 'unexpected_issuer';
    case UnexpectedAudience = 'unexpected_audience';
    case MissingTokenId = 'missing_token_id';
    case InvalidSubject = 'invalid_subject';
    case InvalidDate = 'invalid_date';
    case NotYetValid = 'not_yet_valid';
    case Expired = 'expired';
    case InvalidLifetime = 'invalid_lifetime';
}
