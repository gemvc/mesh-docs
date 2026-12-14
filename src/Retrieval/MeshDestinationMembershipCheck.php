<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Invoke\DestinationTrust;

final class MeshDestinationMembershipCheck implements DestinationMembershipCheck
{
    public function __construct(private readonly DestinationTrust $destinations)
    {
    }

    public function assertSendable(NetworkId $network, InstanceRecord $instance, UtcTimestamp $now): void
    {
        $this->destinations->assertSendable($network, $instance, $now);
    }
}
