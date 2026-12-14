<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;

/** RS256 workload proof for one documentation GET. This class does not sign responses. */
final class MeshWorkloadRequestSigner implements DocumentationRequestSigner
{
    public const MEDIA_TYPE = 'application/vnd.oai.openapi+json';

    public function __construct(
        private readonly LocalWorkload $local,
        private readonly InstantClock $clock,
    ) {
    }

    public function sign(ServiceId $destination, string $path): SignedDocumentationRequest
    {
        $payload = new ApplicationPayload('', self::MEDIA_TYPE);
        $binding = HttpRequestBinding::digest('GET', $destination->value, $path, [], $payload);
        $nonce = bin2hex(random_bytes(16));
        $audience = $this->local->audienceFor($destination->value);
        $proof = WorkloadProof::sign(
            $this->local->memberKey,
            $this->local->credential,
            $audience,
            $destination,
            $this->clock->now(),
            60,
            $nonce,
            $binding,
        );

        return new SignedDocumentationRequest(
            ContentMetadata::requestHeaders($payload, [
                [MeshHttpHeaders::WORKLOAD_TOKEN, $proof->material],
            ]),
            $payload,
            $audience,
            $binding,
            $nonce,
        );
    }
}
