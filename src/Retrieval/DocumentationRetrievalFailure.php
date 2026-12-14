<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

enum DocumentationRetrievalFailure: string
{
    case Missing = 'missing';
    case Unauthorized = 'unauthorized';
    case Authentication = 'authentication';
    case IdentityMismatch = 'identity_mismatch';
    case InvalidDestination = 'invalid_destination';
    case Transport = 'transport';
    case Timeout = 'timeout';
    case Redirect = 'redirect';
    case Oversized = 'oversized';
    case MediaType = 'media_type';
    case Malformed = 'malformed';
    case VersionMismatch = 'version_mismatch';
    case FingerprintMismatch = 'fingerprint_mismatch';
    case ResponseAuthentication = 'response_authentication';
}
