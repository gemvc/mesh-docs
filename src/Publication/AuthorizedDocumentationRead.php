<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Publication;

use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;

/** One documentation read that passed workload authentication and the publication guard. */
final readonly class AuthorizedDocumentationRead
{
    public function __construct(
        public VerifiedWorkloadContext $caller,
        public string $audience,
        public string $requestBinding,
        public string $requestJti,
    ) {
    }
}
