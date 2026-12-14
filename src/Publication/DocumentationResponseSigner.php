<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Publication;

use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;

/**
 * Binds the OpenAPI bytes to the authenticated request with the existing RS256 response statement.
 */
final class DocumentationResponseSigner
{
    public function __construct(private readonly LocalWorkload $responder)
    {
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    public function sign(AuthorizedDocumentationRead $request, ApplicationPayload $document): array
    {
        $credential = $this->responder->credential;
        $statement = HttpResponseStatement::fromPayload(
            $request->audience,
            $request->requestBinding,
            $request->requestJti,
            $credential->networkId,
            $credential->serviceId,
            $credential->instanceId,
            $credential->credentialId,
            200,
            $document,
        );
        $json = $statement->canonicalJson();
        $signature = $this->responder->signer->sign($json, new KeyId($credential->publicKeyId->value));
        $headers = ContentMetadata::requestHeaders($document, []);
        $headers[] = [MeshHttpHeaders::RESPONSE_DOCUMENT, $json];
        $headers[] = [MeshHttpHeaders::RESPONSE_SIGNATURE, $signature->detachedJws];

        return $headers;
    }
}
