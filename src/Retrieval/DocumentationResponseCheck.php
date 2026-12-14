<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;

interface DocumentationResponseCheck
{
    public function assertAuthentic(
        RawHttpResponse $raw,
        ApplicationPayload $payload,
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        InstanceRecord $instance,
    ): void;
}
