<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

interface DestinationMembershipCheck
{
    public function assertSendable(NetworkId $network, InstanceRecord $instance, UtcTimestamp $now): void;
}
