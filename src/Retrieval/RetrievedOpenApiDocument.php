<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Documentation\ServiceDocument;

/** Exact accepted OpenAPI bytes after response authentication and body checks. */
final readonly class RetrievedOpenApiDocument
{
    public function __construct(
        public ServiceDocument $document,
        public string $bytes,
    ) {
    }
}
