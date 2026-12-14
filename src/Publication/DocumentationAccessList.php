<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Publication;

use Gemvc\Mesh\Contracts\Identity\ServiceId;

/** Callers that may read workload-restricted documentation. A descriptor is not an entry. */
final readonly class DocumentationAccessList
{
    /** @param list<ServiceId> $callers */
    public function __construct(public array $callers)
    {
    }

    public function allows(ServiceId $caller): bool
    {
        foreach ($this->callers as $allowed) {
            if ($allowed->value === $caller->value) {
                return true;
            }
        }

        return false;
    }
}
