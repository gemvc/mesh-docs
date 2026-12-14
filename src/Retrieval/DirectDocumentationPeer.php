<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Http\Destination\TransportPolicy;

/**
 * A peer the operator already verified. The descriptor does not choose the origin.
 */
final readonly class DirectDocumentationPeer
{
    public function __construct(
        public NetworkId $networkId,
        public InstanceRecord $instance,
        public TransportPolicy $policy,
        public DocumentationDescriptor $descriptor,
    ) {
    }
}
