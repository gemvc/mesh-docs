<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use Gemvc\Mesh\Identity\Clock\InstantClock;

/** A signed request does not authenticate the response. This check reuses the HTTP response verifier. */
final class MeshHttpResponseCheck implements DocumentationResponseCheck
{
    public function __construct(
        private readonly HttpResponseVerifier $responses,
        private readonly InstantClock $clock,
    ) {
    }

    public function assertAuthentic(
        RawHttpResponse $raw,
        ApplicationPayload $payload,
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        InstanceRecord $instance,
    ): void {
        $this->responses->verify(
            $raw,
            $payload,
            $audience,
            $requestBinding,
            $requestJti,
            $networkId,
            $instance,
            $this->clock->now(),
        );
    }
}
