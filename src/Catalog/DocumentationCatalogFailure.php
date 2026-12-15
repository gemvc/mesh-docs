<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Catalog;

/**
 * Safe outcome of one catalog entry or of the build itself.
 * Names and bodies are not part of this value.
 */
enum DocumentationCatalogFailure: string
{
    case Unauthorized = 'unauthorized';
    case Missing = 'missing';
    case InvalidDestination = 'invalid_destination';
    case Authentication = 'authentication';
    case ResponseAuthentication = 'response_authentication';
    case Timeout = 'timeout';
    case Transport = 'transport';
    case Oversized = 'oversized';
    case InvalidOpenApi = 'invalid_openapi';
    case VersionMismatch = 'version_mismatch';
    case FingerprintMismatch = 'fingerprint_mismatch';
    case Deadline = 'deadline';
    case PeerLimit = 'peer_limit';
    case AggregateLimit = 'aggregate_limit';
    case Conflict = 'conflict';
    case OutsideScope = 'outside_scope';
}
