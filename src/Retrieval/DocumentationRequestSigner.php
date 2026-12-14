<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Identity\ServiceId;

interface DocumentationRequestSigner
{
    /** Workload proof for this GET. Consumer bearer tokens are not an input. */
    public function sign(ServiceId $destination, string $path): SignedDocumentationRequest;
}
