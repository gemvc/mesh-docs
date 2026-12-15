<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Catalog;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;

/** One safe diagnostic. A null service id is a limit of the whole build. */
final readonly class DocumentationCatalogDiagnostic
{
    public function __construct(
        public ?string $serviceId,
        public DocumentationCatalogFailure $failure,
    ) {
        if ($serviceId !== null && $serviceId === '') {
            throw new InvalidContractException('Catalog diagnostic service id is empty.');
        }
    }
}
