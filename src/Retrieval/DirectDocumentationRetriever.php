<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Documentation\DocumentationVisibility;
use Gemvc\Mesh\Contracts\Documentation\SchemaDocument;
use Gemvc\Mesh\Contracts\Documentation\ServiceDocument;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Http\Destination\DestinationGuard;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Clock\InstantClock;

/**
 * Direct GET of one service-owned OpenAPI document.
 *
 * The descriptor path is joined to the verified instance origin.
 * The production transport is {@see CurlHttpTransport} with a 1 MiB write-callback cap.
 * The same 1 MiB bound is checked again on the returned bytes.
 * Workload-restricted documents require HTTPS. RS256 does not encrypt the bytes.
 */
final class DirectDocumentationRetriever
{
    public const MAX_BODY_BYTES = 1048576;

    public function __construct(
        private readonly DocumentationRequestSigner $signer,
        private readonly DestinationMembershipCheck $membership,
        private readonly DocumentationResponseCheck $responses,
        private readonly HttpRoundTrip $transport,
        private readonly InstantClock $clock,
    ) {
    }

    public function retrieve(DirectDocumentationPeer $peer, float $deadlineSeconds = 5.0): RetrievedOpenApiDocument
    {
        $this->assertPeer($peer);
        $signed = $this->signer->sign($peer->instance->serviceId, $peer->descriptor->path);
        $this->rejectCallerCredentials($signed->headers);
        $headers = $signed->headers;
        $headers[] = ['Accept-Encoding', 'identity'];
        $url = DestinationGuard::requestUrl($peer->instance, $peer->descriptor->path);
        $https = str_starts_with($url, 'https:');
        try {
            $raw = $this->transport->execute(new OutboundHttpRequest(
                'GET',
                $url,
                $headers,
                $signed->payload->bytes,
                $deadlineSeconds,
                $https,
                $peer->policy->tlsCaFile,
                $peer->policy->allowedPeerAddresses,
                DestinationGuard::resolvePins($peer->instance, $peer->policy),
                self::MAX_BODY_BYTES,
            ));
        } catch (TransportException $exception) {
            throw $this->transportFailure($exception);
        }
        if ($raw->status >= 300 && $raw->status < 400) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Redirect);
        }
        if ($raw->status === 401 || $raw->status === 403) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Unauthorized);
        }
        if ($raw->status === 404) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Missing);
        }
        if ($raw->status !== 200) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Transport);
        }
        $this->assertTransferLimits($raw->headers, $raw->body);
        $payload = new ApplicationPayload($raw->body, $this->mediaType($raw->headers));
        try {
            $this->responses->assertAuthentic(
                $raw,
                $payload,
                $signed->audience,
                $signed->requestBinding,
                $signed->requestJti,
                $peer->networkId,
                $peer->instance,
            );
        } catch (AuthenticationFailed) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::ResponseAuthentication);
        }
        $document = $this->acceptedDocument($peer->descriptor, $payload);

        return new RetrievedOpenApiDocument($document, $raw->body);
    }

    private function assertPeer(DirectDocumentationPeer $peer): void
    {
        if ($peer->descriptor->serviceId->value !== $peer->instance->serviceId->value) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::IdentityMismatch);
        }
        if ($peer->policy->allowedPeerAddresses === []) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::InvalidDestination);
        }
        try {
            DestinationGuard::assertAllowed($peer->instance, $peer->policy);
            $base = DestinationGuard::validatedBase($peer->instance->baseUrl);
        } catch (TransportException | InvalidContractException) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::InvalidDestination);
        }
        if ($base['scheme'] !== 'https' && $peer->descriptor->visibility !== DocumentationVisibility::Public) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::InvalidDestination);
        }
        try {
            $this->membership->assertSendable($peer->networkId, $peer->instance, $this->clock->now());
        } catch (AuthenticationFailed | AuthorizationDenied) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Authentication);
        }
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    private function rejectCallerCredentials(array $headers): void
    {
        foreach ($headers as $header) {
            if (strtolower($header[0]) === 'authorization') {
                throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Authentication);
            }
        }
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    private function assertTransferLimits(array $headers, string $body): void
    {
        $lengths = [];
        foreach ($headers as $header) {
            $name = strtolower($header[0]);
            if ($name === 'content-encoding' && strtolower(trim($header[1])) !== 'identity') {
                throw new DocumentationRetrievalException(DocumentationRetrievalFailure::MediaType);
            }
            if ($name === 'content-length') {
                $lengths[] = $header[1];
            }
        }
        if (count($lengths) > 1) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Transport);
        }
        if ($lengths !== []) {
            if (!ctype_digit($lengths[0]) || (int) $lengths[0] > self::MAX_BODY_BYTES) {
                throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Oversized);
            }
            if ((int) $lengths[0] !== strlen($body)) {
                throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Transport);
            }
        }
        if (strlen($body) > self::MAX_BODY_BYTES) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Oversized);
        }
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    private function mediaType(array $headers): string
    {
        $values = [];
        foreach ($headers as $header) {
            if (strtolower($header[0]) === 'content-type') {
                $values[] = $header[1];
            }
        }
        if (count($values) !== 1) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::MediaType);
        }
        $type = strtolower(trim(explode(';', $values[0], 2)[0]));
        if ($type !== 'application/vnd.oai.openapi+json' && $type !== 'application/json') {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::MediaType);
        }

        return $type;
    }

    private function acceptedDocument(DocumentationDescriptor $descriptor, ApplicationPayload $payload): ServiceDocument
    {
        if ($descriptor->fingerprint !== null) {
            $actual = hash('sha256', $payload->bytes);
            if (!hash_equals($descriptor->fingerprint, $actual)) {
                throw new DocumentationRetrievalException(DocumentationRetrievalFailure::FingerprintMismatch);
            }
        }
        $this->assertOpenApiDocument($descriptor, $payload->bytes);
        try {
            $schema = new SchemaDocument($payload->mediaType, $payload->bytes);
        } catch (InvalidContractException) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Malformed);
        }

        return new ServiceDocument($descriptor->serviceId, $schema, $descriptor->apiVersion);
    }

    private function assertOpenApiDocument(DocumentationDescriptor $descriptor, string $bytes): void
    {
        $decoded = json_decode($bytes, false, 64);
        if (json_last_error() !== JSON_ERROR_NONE || !$decoded instanceof \stdClass) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Malformed);
        }
        $openapi = $decoded->openapi ?? null;
        $info = $decoded->info ?? null;
        if (!is_string($openapi) || !$info instanceof \stdClass) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Malformed);
        }
        $title = $info->title ?? null;
        $apiVersion = $info->version ?? null;
        if (!is_string($title) || $title === '') {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Malformed);
        }
        if ($openapi !== $descriptor->openapiVersion || !is_string($apiVersion) || $apiVersion !== $descriptor->apiVersion) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::VersionMismatch);
        }
        if (!property_exists($decoded, 'paths') || !$decoded->paths instanceof \stdClass) {
            throw new DocumentationRetrievalException(DocumentationRetrievalFailure::Malformed);
        }
    }

    private function transportFailure(TransportException $exception): DocumentationRetrievalException
    {
        $message = $exception->getMessage();
        if (str_contains($message, 'redirect')) {
            return new DocumentationRetrievalException(DocumentationRetrievalFailure::Redirect);
        }
        if (str_contains($message, 'headers exceeded')) {
            return new DocumentationRetrievalException(DocumentationRetrievalFailure::Transport);
        }
        if (str_contains($message, 'exceeded')) {
            return new DocumentationRetrievalException(DocumentationRetrievalFailure::Oversized);
        }
        if (str_contains($message, 'timed out') || str_contains($message, 'Timeout')) {
            return new DocumentationRetrievalException(DocumentationRetrievalFailure::Timeout);
        }
        if (str_contains($message, 'peer address') || str_contains($message, 'Destination')) {
            return new DocumentationRetrievalException(DocumentationRetrievalFailure::InvalidDestination);
        }

        return new DocumentationRetrievalException(DocumentationRetrievalFailure::Transport);
    }
}
