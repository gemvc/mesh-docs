<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Publication;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Documentation\DocumentationVisibility;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticationContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticator;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Headers\MeshSecurityHeaders;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;

/**
 * Authenticates one documentation GET, then asks the publication guard for authorization.
 * This is not {@see \Gemvc\Mesh\Http\Inbound\HttpInboundAuthenticator}: a documentation path
 * is not a service-definition endpoint.
 */
final class DocumentationInboundAuthorizer
{
    public function __construct(
        private readonly WorkloadAuthenticator $authenticator,
        private readonly DocumentationPublicationGuard $guard,
        private readonly NetworkId $networkId,
        private readonly ServiceId $localService,
        private readonly string $audience,
        private readonly InstantClock $clock,
        private readonly bool $publicPublicationEnabled,
    ) {
    }

    /**
     * @param array<string, string> $query
     * @param list<array{0: string, 1: string}> $headers
     */
    public function authorize(
        DocumentationDescriptor $descriptor,
        string $method,
        string $path,
        array $query,
        array $headers,
        string $body,
        PublicationChannel $channel,
    ): AuthorizedDocumentationRead {
        if ($descriptor->serviceId->value !== $this->localService->value || $method !== 'GET' || $path !== $descriptor->path || $query !== []) {
            throw new AuthenticationFailed('Documentation request is not the published resource.');
        }
        if (MeshSecurityHeaders::hasAnyDelegationHeader($headers)) {
            throw new AuthenticationFailed('User delegation is not accepted for documentation.');
        }
        MeshSecurityHeaders::rejectSpoofedUserHeaders($headers);
        try {
            $payload = ContentMetadata::payloadFrom($headers, $body);
            $binding = HttpRequestBinding::digest('GET', $this->localService->value, $path, [], $payload);
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('Documentation request metadata is invalid.', 0, $exception);
        }
        $token = MeshSecurityHeaders::workloadToken($headers);
        $caller = $this->authenticator->authenticate(
            new UnverifiedMaterial(WorkloadProof::SCHEME, $token),
            new WorkloadAuthenticationContext(
                $this->networkId,
                $this->audience,
                $this->localService,
                $this->clock->now(),
                $binding,
            ),
        );
        $this->guard->assertMayRead($descriptor, $caller, $this->publicPublicationEnabled);
        if ($descriptor->visibility !== DocumentationVisibility::Public && !$channel->isHttps()) {
            throw new AuthorizationDenied('Workload-restricted documentation requires the local TLS listener.');
        }

        return new AuthorizedDocumentationRead($caller, $this->audience, $binding, $this->authenticatedNonce($token));
    }

    private function authenticatedNonce(string $token): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new AuthenticationFailed('Workload proof is missing or ambiguous.');
        }
        try {
            $json = Base64Url::decode($parts[1]);
        } catch (\InvalidArgumentException) {
            throw new AuthenticationFailed('Workload proof is missing or ambiguous.');
        }
        $claims = json_decode($json, false, 8);
        $nonce = $claims instanceof \stdClass && isset($claims->jti) && is_string($claims->jti) ? $claims->jti : '';
        if (preg_match('/\A[A-Za-z0-9_-]{16,128}\z/', $nonce) !== 1) {
            throw new AuthenticationFailed('Workload proof is missing or ambiguous.');
        }

        return $nonce;
    }
}
