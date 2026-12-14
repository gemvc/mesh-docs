<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;

final readonly class SignedDocumentationRequest
{
    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public function __construct(
        public array $headers,
        public ApplicationPayload $payload,
        public string $audience,
        public string $requestBinding,
        public string $requestJti,
    ) {
    }
}
