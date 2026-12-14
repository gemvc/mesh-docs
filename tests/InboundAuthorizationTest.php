<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Tests;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticationContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticator;
use Gemvc\Mesh\Docs\Publication\DocumentationAccessList;
use Gemvc\Mesh\Docs\Publication\DocumentationInboundAuthorizer;
use Gemvc\Mesh\Docs\Publication\DocumentationPublicationGuard;
use Gemvc\Mesh\Docs\Publication\PublicationChannel;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;
use PHPUnit\Framework\TestCase;

final class InboundAuthorizationTest extends TestCase
{
    public function testAuthorizedWorkloadReachesTheGuard(): void
    {
        $authenticator = new RecordingAuthenticator(new ServiceId('ledger'));
        $authorizer = $this->authorizer($authenticator, ['ledger'], false);
        $read = $authorizer->authorize($this->descriptor(null), 'GET', '/docs/openapi.json', [], [
            $this->proof(),
            ['content-type', 'application/vnd.oai.openapi+json'],
            ['content-length', '0'],
        ], '', PublicationChannel::localTlsListener());

        self::assertSame('ledger', $read->caller->serviceId->value);
        self::assertSame('0123456789abcdef', $read->requestJti);
        self::assertSame(WorkloadProof::SCHEME, $authenticator->scheme);
        self::assertNotNull($authenticator->binding);
        self::assertStringStartsWith('v2|http|', $authenticator->binding);
    }

    public function testWrongPathDoesNotAuthenticate(): void
    {
        $authenticator = new RecordingAuthenticator(new ServiceId('ledger'));
        $authorizer = $this->authorizer($authenticator, ['ledger'], false);
        try {
            $authorizer->authorize($this->descriptor(null), 'GET', '/api/Catalog/list', [], [
                $this->proof(),
            ], '', PublicationChannel::localTlsListener());
            self::fail('expected rejection');
        } catch (AuthenticationFailed $exception) {
            self::assertStringNotContainsString('secret-document', $exception->getMessage());
        }
        self::assertNull($authenticator->binding);
    }

    public function testAuthenticatedStrangerIsDenied(): void
    {
        $authenticator = new RecordingAuthenticator(new ServiceId('stranger'));
        $authorizer = $this->authorizer($authenticator, ['ledger'], false);
        $this->expectException(AuthorizationDenied::class);
        $authorizer->authorize($this->descriptor(null), 'GET', '/docs/openapi.json', [], [
            $this->proof(),
            ['content-type', 'application/vnd.oai.openapi+json'],
            ['content-length', '0'],
        ], '', PublicationChannel::localTlsListener());
    }

    public function testDelegationAndMissingProofAreRejected(): void
    {
        $authenticator = new RecordingAuthenticator(new ServiceId('ledger'));
        $authorizer = $this->authorizer($authenticator, ['ledger'], false);
        try {
            $authorizer->authorize($this->descriptor(null), 'GET', '/docs/openapi.json', [], [
                $this->proof(),
                ['x-gemvc-user-delegation', 'grant'],
            ], '', PublicationChannel::localTlsListener());
            self::fail('expected delegation rejection');
        } catch (AuthenticationFailed) {
            self::assertNull($authenticator->binding);
        }
        try {
            $authorizer->authorize($this->descriptor(null), 'GET', '/docs/openapi.json', [], [], '', PublicationChannel::localTlsListener());
            self::fail('expected missing proof');
        } catch (AuthenticationFailed $exception) {
            self::assertStringNotContainsString('secret-document', $exception->getMessage());
        }
    }

    public function testPublicPublicationStillRequiresAWorkloadProof(): void
    {
        $authenticator = new RecordingAuthenticator(new ServiceId('stranger'));
        $authorizer = $this->authorizer($authenticator, [], true);
        $read = $authorizer->authorize($this->descriptor('public'), 'GET', '/docs/openapi.json', [], [
            $this->proof(),
            ['content-type', 'application/vnd.oai.openapi+json'],
            ['content-length', '0'],
        ], '', PublicationChannel::localCleartextListener());
        self::assertSame('stranger', $read->caller->serviceId->value);

        $closed = $this->authorizer(new RecordingAuthenticator(new ServiceId('stranger')), [], false);
        $this->expectException(AuthorizationDenied::class);
        $closed->authorize($this->descriptor('public'), 'GET', '/docs/openapi.json', [], [
            $this->proof(),
            ['content-type', 'application/vnd.oai.openapi+json'],
            ['content-length', '0'],
        ], '', PublicationChannel::localTlsListener());
    }

    public function testCleartextListenerDoesNotReleaseWorkloadDocumentationWhenForwardedProtocolSaysHttps(): void
    {
        $authenticator = new RecordingAuthenticator(new ServiceId('ledger'));
        $authorizer = $this->authorizer($authenticator, ['ledger'], false);
        try {
            $authorizer->authorize($this->descriptor(null), 'GET', '/docs/openapi.json', [], [
                $this->proof(),
                ['content-type', 'application/vnd.oai.openapi+json'],
                ['content-length', '0'],
                ['x-forwarded-proto', 'https'],
                ['forwarded', 'proto=https'],
            ], '', PublicationChannel::localCleartextListener());
            self::fail('cleartext listener released a workload document');
        } catch (AuthorizationDenied $exception) {
            self::assertSame('Workload-restricted documentation requires the local TLS listener.', $exception->getMessage());
        }
        self::assertNotNull($authenticator->binding);
    }

    /** @param list<string> $allowed */
    private function authorizer(WorkloadAuthenticator $authenticator, array $allowed, bool $publicEnabled): DocumentationInboundAuthorizer
    {
        $ids = [];
        foreach ($allowed as $id) {
            $ids[] = new ServiceId($id);
        }

        return new DocumentationInboundAuthorizer(
            $authenticator,
            new DocumentationPublicationGuard(new DocumentationAccessList($ids)),
            new NetworkId('net'),
            new ServiceId('catalog'),
            'mesh/catalog',
            new FixedClock(),
            $publicEnabled,
        );
    }

    /** @return array{0: string, 1: string} */
    private function proof(): array
    {
        $header = Base64Url::encode('{"alg":"RS256","kid":"k"}');
        $payload = Base64Url::encode('{"jti":"0123456789abcdef"}');

        return ['x-gemvc-workload-token', $header . '.' . $payload . '.sig'];
    }

    private function descriptor(?string $visibility): DocumentationDescriptor
    {
        $data = [
            'descriptor_version' => 1,
            'service_id' => 'catalog',
            'path' => '/docs/openapi.json',
            'api_version' => '2026.1',
            'openapi_version' => '3.1.0',
        ];
        if ($visibility !== null) {
            $data['visibility'] = $visibility;
        }

        return DocumentationDescriptor::fromArray($data);
    }
}

final class RecordingAuthenticator implements WorkloadAuthenticator
{
    public ?string $binding = null;

    public string $scheme = '';

    public function __construct(private readonly ServiceId $caller)
    {
    }

    public function authenticate(UnverifiedMaterial $presented, WorkloadAuthenticationContext $expected): VerifiedWorkloadContext
    {
        $this->scheme = $presented->scheme;
        $this->binding = $expected->requestBinding;

        return new VerifiedWorkloadContext(
            $expected->expectedNetwork,
            $this->caller,
            new InstanceId('caller-1'),
            new CredentialId('caller-cred'),
        );
    }
}
