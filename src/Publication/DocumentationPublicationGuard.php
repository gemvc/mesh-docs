<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Publication;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Documentation\DocumentationVisibility;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;

/**
 * Authorization after {@see \Gemvc\Mesh\Contracts\Security\WorkloadAuthenticator} has succeeded.
 * Public visibility still requires an authenticated workload and an explicit operator flag.
 * This guard does not serve bytes.
 */
final class DocumentationPublicationGuard
{
    public function __construct(private readonly DocumentationAccessList $access)
    {
    }

    public function assertMayRead(
        DocumentationDescriptor $descriptor,
        VerifiedWorkloadContext $caller,
        bool $publicPublicationEnabled,
    ): void {
        if ($descriptor->visibility === DocumentationVisibility::Public) {
            if (!$publicPublicationEnabled) {
                throw new AuthorizationDenied('Public documentation is not enabled.');
            }

            return;
        }
        if (!$this->access->allows($caller->serviceId)) {
            throw new AuthorizationDenied('Documentation retrieval is not authorized.');
        }
    }
}
