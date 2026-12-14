<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Tests;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Documentation\DocumentationVisibility;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Node\CapabilitySet;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Docs\Publication\DocumentationAccessList;
use Gemvc\Mesh\Docs\Publication\DocumentationPublicationGuard;
use Gemvc\Mesh\Docs\Retrieval\DestinationMembershipCheck;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationPeer;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationRetriever;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRequestSigner;
use Gemvc\Mesh\Docs\Retrieval\DocumentationResponseCheck;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalException;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalFailure;
use Gemvc\Mesh\Docs\Retrieval\SignedDocumentationRequest;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Enrollment\ScopedRevocation;
use Gemvc\Mesh\Identity\Enrollment\StoredMembership;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use PHPUnit\Framework\TestCase;

final class DirectRetrievalTest extends TestCase
{
    private const SECRET = 'P92_SECRET_DOCUMENT_BYTES';

    public function testAuthorizedRetrievalDoesNotUseACallerUrl(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $transport = new RecordingRoundTrip($this->response($body));
        $peer = $this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body);
        $result = $this->retriever($transport)->retrieve($peer);

        self::assertSame($body, $result->bytes);
        self::assertSame('https://10.1.2.3:8443/docs/openapi.json', $transport->urls[0]);
        self::assertSame('GET', $transport->methods[0]);
        self::assertSame(['10.1.2.3'], $transport->pins[0]);
        self::assertSame([], $transport->resolvePins[0]);
        self::assertSame(DirectDocumentationRetriever::MAX_BODY_BYTES, $transport->limits[0]);
        self::assertSame(1048576, $transport->limits[0]);
        self::assertFalse(class_exists(\Gemvc\Documentation\OpenApiJsonPublisher::class));
        self::assertFalse(class_exists(\Gemvc\Core\Application::class));
    }

    public function testIpv6OriginStaysOnTheVerifiedInstance(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $transport = new RecordingRoundTrip($this->response($body));
        $peer = $this->peer('https://[2001:db8::10]:8443', ['2001:db8::10'], $body);

        $this->retriever($transport)->retrieve($peer);

        self::assertSame('https://[2001:db8::10]:8443/docs/openapi.json', $transport->urls[0]);
        self::assertSame([], $transport->resolvePins[0]);
    }

    public function testHostnamePinIsBoundToTheRequestedHostAndPort(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $transport = new RecordingRoundTrip($this->response($body));

        $this->retriever($transport)->retrieve($this->peer('https://catalog.internal:8443', ['10.9.8.7'], $body));

        self::assertSame('https://catalog.internal:8443/docs/openapi.json', $transport->urls[0]);
        self::assertSame(['catalog.internal:8443:10.9.8.7'], $transport->resolvePins[0]);
    }

    public function testExternalReferenceIsNotFetched(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $body = str_replace(
            '"paths":{"/catalog/list":{}}',
            '"paths":{"/catalog/list":{}},"components":{"schemas":{"Pet":{"$ref":"https://evil.example/pet.json"}}}',
            $body,
        );
        $transport = new RecordingRoundTrip($this->response($body));

        $result = $this->retriever($transport)->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body));

        self::assertSame(1, $transport->calls);
        self::assertStringContainsString('https://evil.example/pet.json', $result->bytes);
    }

    public function testEmptyAddressPinsAreRejectedBeforeTheTransport(): void
    {
        $transport = new RecordingRoundTrip($this->response($this->document('3.1.0', '2026.1')));

        $this->expectFailure(
            DocumentationRetrievalFailure::InvalidDestination,
            fn () => $this->retriever($transport)->retrieve($this->peer('https://catalog.internal', [], $this->document('3.1.0', '2026.1'))),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testWorkloadRestrictedDocumentationRejectsPlainHttpEvenWhenThePolicyAllowsIt(): void
    {
        $transport = new RecordingRoundTrip($this->response(self::SECRET));
        $body = $this->document('3.1.0', '2026.1');
        $peer = new DirectDocumentationPeer(
            new NetworkId('net'),
            $this->instance('http://10.1.2.3:8080'),
            new TransportPolicy(new ServiceId('catalog'), new InstanceId('catalog-1'), 'http://10.1.2.3:8080', true, null, ['10.1.2.3']),
            $this->descriptor($body),
        );

        $this->expectFailure(
            DocumentationRetrievalFailure::InvalidDestination,
            fn () => $this->retriever($transport)->retrieve($peer),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testExplicitPublicDocumentationMayUseAuthorizedPlainHttp(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $transport = new RecordingRoundTrip($this->response($body));
        $peer = new DirectDocumentationPeer(
            new NetworkId('net'),
            $this->instance('http://10.1.2.3:8080'),
            new TransportPolicy(new ServiceId('catalog'), new InstanceId('catalog-1'), 'http://10.1.2.3:8080', true, null, ['10.1.2.3']),
            DocumentationDescriptor::fromArray([
                'descriptor_version' => 1,
                'service_id' => 'catalog',
                'path' => '/docs/openapi.json',
                'api_version' => '2026.1',
                'openapi_version' => '3.1.0',
                'visibility' => 'public',
                'fingerprint' => hash('sha256', $body),
            ]),
        );

        $result = $this->retriever($transport)->retrieve($peer);

        self::assertSame($body, $result->bytes);
        self::assertSame('http://10.1.2.3:8080/docs/openapi.json', $transport->urls[0]);
        self::assertFalse($transport->https[0]);
    }

    public function testPlainHttpRequiresTheExistingPolicy(): void
    {
        $transport = new RecordingRoundTrip($this->response(self::SECRET));

        $this->expectFailure(
            DocumentationRetrievalFailure::InvalidDestination,
            fn () => $this->retriever($transport)->retrieve($this->peer('http://10.1.2.3:8080', ['10.1.2.3'], self::SECRET)),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testUnlistedLiteralAddressIsRejectedBeforeTheTransport(): void
    {
        $transport = new RecordingRoundTrip($this->response(self::SECRET));

        $this->expectFailure(
            DocumentationRetrievalFailure::InvalidDestination,
            fn () => $this->retriever($transport)->retrieve($this->peer('https://169.254.169.254', ['10.1.2.3'], self::SECRET)),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testServiceMismatchDoesNotSend(): void
    {
        $transport = new RecordingRoundTrip($this->response(self::SECRET));
        $peer = new DirectDocumentationPeer(
            new NetworkId('net'),
            $this->instance('https://10.1.2.3:8443'),
            $this->policy('https://10.1.2.3:8443', ['10.1.2.3']),
            DocumentationDescriptor::fromArray([
                'descriptor_version' => 1,
                'service_id' => 'other',
                'path' => '/docs/openapi.json',
                'api_version' => '2026.1',
                'openapi_version' => '3.1.0',
            ]),
        );

        $this->expectFailure(
            DocumentationRetrievalFailure::IdentityMismatch,
            fn () => $this->retriever($transport)->retrieve($peer),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testInstanceMismatchDoesNotSend(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $transport = new RecordingRoundTrip($this->response(self::SECRET));
        $peer = new DirectDocumentationPeer(
            new NetworkId('net'),
            $this->instance('https://10.1.2.3:8443'),
            new TransportPolicy(new ServiceId('catalog'), new InstanceId('other-instance'), 'https://10.1.2.3:8443', false, null, ['10.1.2.3']),
            $this->descriptor($body),
        );

        $this->expectFailure(
            DocumentationRetrievalFailure::InvalidDestination,
            fn () => $this->retriever($transport)->retrieve($peer),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testRedirectStatusDoesNotReturnTheBody(): void
    {
        $transport = new RecordingRoundTrip(new RawHttpResponse(302, [['location', 'https://evil.example/docs']], self::SECRET));

        $this->expectFailure(DocumentationRetrievalFailure::Redirect, fn () => $this->retriever($transport)->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], self::SECRET)));
    }

    public function testTransportRedirectExceptionDoesNotReturnTheBody(): void
    {
        $transport = new ThrowingRoundTrip(new \Gemvc\Mesh\Contracts\Exception\TransportException('HTTP redirects are not followed.'));

        $this->expectFailure(DocumentationRetrievalFailure::Redirect, fn () => $this->retriever($transport)->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], self::SECRET)));
    }

    public function testHtmlAndFingerprintMismatchStayClosed(): void
    {
        $transport = new RecordingRoundTrip(new RawHttpResponse(200, [['content-type', 'text/html']], '<html>' . self::SECRET . '</html>'));
        $this->expectFailure(DocumentationRetrievalFailure::MediaType, fn () => $this->retriever($transport)->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], self::SECRET)));

        $body = $this->document('3.1.0', '2026.1');
        $wrong = $this->descriptor($body);
        $peer = new DirectDocumentationPeer(
            new NetworkId('net'),
            $this->instance('https://10.1.2.3:8443'),
            $this->policy('https://10.1.2.3:8443', ['10.1.2.3']),
            DocumentationDescriptor::fromArray([
                'descriptor_version' => 1,
                'service_id' => 'catalog',
                'path' => '/docs/openapi.json',
                'api_version' => '2026.1',
                'openapi_version' => '3.1.0',
                'fingerprint' => str_repeat('ab', 32),
            ]),
        );
        $transport = new RecordingRoundTrip($this->response($body));
        $this->expectFailure(DocumentationRetrievalFailure::FingerprintMismatch, fn () => $this->retriever($transport)->retrieve($peer));
        self::assertNotSame(str_repeat('ab', 32), hash('sha256', $body));
        unset($wrong);
    }

    public function testVersionMalformedDepthAndCompression(): void
    {
        $mismatch = $this->document('3.0.0', '2026.1');
        $this->expectFailure(
            DocumentationRetrievalFailure::VersionMismatch,
            fn () => $this->retriever(new RecordingRoundTrip($this->response($mismatch)))->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $mismatch)),
        );
        $this->expectFailure(
            DocumentationRetrievalFailure::Malformed,
            fn () => $this->retriever(new RecordingRoundTrip($this->response('{')))->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], '{')),
        );
        $deep = str_repeat('{"a":', 70) . '1' . str_repeat('}', 70);
        $this->expectFailure(
            DocumentationRetrievalFailure::Malformed,
            fn () => $this->retriever(new RecordingRoundTrip($this->response($deep)))->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $deep)),
        );
        $body = $this->document('3.1.0', '2026.1');
        $encoded = new RawHttpResponse(200, [['content-type', 'application/json'], ['content-encoding', 'gzip']], $body);
        $this->expectFailure(
            DocumentationRetrievalFailure::MediaType,
            fn () => $this->retriever(new RecordingRoundTrip($encoded))->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body)),
        );
    }

    public function testOpenApiObjectsStayDistinctFromArrays(): void
    {
        $emptyPaths = '{"openapi":"3.1.0","info":{"title":"Catalog","version":"2026.1"},"paths":{}}';
        $result = $this->retriever(new RecordingRoundTrip($this->response($emptyPaths)))
            ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $emptyPaths));
        self::assertSame($emptyPaths, $result->bytes);

        foreach ([
            '{"openapi":"3.1.0","info":{"title":"Catalog","version":"2026.1"},"paths":[]}',
            '{"openapi":"3.1.0","info":[],"paths":{}}',
            '{"openapi":"3.1.0","info":{"title":"","version":"2026.1"},"paths":{}}',
            '[]',
            '{}',
        ] as $body) {
            $this->expectFailure(
                DocumentationRetrievalFailure::Malformed,
                fn () => $this->retriever(new RecordingRoundTrip($this->response($body)))
                    ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body)),
            );
        }
    }

    public function testDuplicateOrEmptyContentTypeIsRejected(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $cases = [
            new RawHttpResponse(200, [['content-type', 'application/json'], ['content-type', 'application/json']], $body),
            new RawHttpResponse(200, [['content-type', ''], ['content-type', 'application/json']], $body),
            new RawHttpResponse(200, [['content-type', '']], $body),
        ];
        foreach ($cases as $response) {
            $this->expectFailure(
                DocumentationRetrievalFailure::MediaType,
                fn () => $this->retriever(new RecordingRoundTrip($response))
                    ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body)),
            );
        }
    }

    public function testOversizedBodiesAreDiscarded(): void
    {
        $huge = str_repeat('a', DirectDocumentationRetriever::MAX_BODY_BYTES + 1);
        $this->expectFailure(
            DocumentationRetrievalFailure::Oversized,
            fn () => $this->retriever(new RecordingRoundTrip(new RawHttpResponse(200, [['content-type', 'application/json']], $huge)))
                ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $huge)),
        );
        $this->expectFailure(
            DocumentationRetrievalFailure::Oversized,
            fn () => $this->retriever(new RecordingRoundTrip(new RawHttpResponse(200, [['content-type', 'application/json'], ['content-length', '2097152']], '{}')))
                ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], '{}')),
        );
        $short = $this->document('3.1.0', '2026.1');
        $this->expectFailure(
            DocumentationRetrievalFailure::Transport,
            fn () => $this->retriever(new RecordingRoundTrip(new RawHttpResponse(200, [['content-type', 'application/json'], ['content-length', '1']], $short)))
                ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $short)),
        );
    }

    public function testUntrustedResponseAndCallerAuthorizationHeader(): void
    {
        $body = $this->document('3.1.0', '2026.1');
        $this->expectFailure(
            DocumentationRetrievalFailure::ResponseAuthentication,
            fn () => $this->retriever(new RecordingRoundTrip($this->response($body)), new RejectingResponseCheck())
                ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body)),
        );
        $this->expectFailure(
            DocumentationRetrievalFailure::Authentication,
            fn () => $this->retriever(new RecordingRoundTrip($this->response($body)), new AcceptingResponseCheck(), new BearerSigner())
                ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body)),
        );
    }

    public function testMembershipFailureDoesNotSend(): void
    {
        $transport = new RecordingRoundTrip($this->response(self::SECRET));
        $this->expectFailure(
            DocumentationRetrievalFailure::Authentication,
            fn () => $this->retriever($transport, new AcceptingResponseCheck(), new FixedSigner(), new DenyingMembership())
                ->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], self::SECRET)),
        );
        self::assertSame(0, $transport->calls);
    }

    public function testWorkloadProofIsRs256AndCarriesNoBearer(): void
    {
        $pem = '';
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        self::assertTrue(openssl_pkey_export($key, $pem));
        $private = new RsaPrivateKey($pem);
        $keyId = new KeyId('catalog-key');
        $credential = new MembershipCredential(
            new CredentialId('catalog-cred'),
            new NetworkId('net'),
            new ServiceId('reader'),
            new InstanceId('reader-1'),
            $keyId,
            new KeyId('issuer-key'),
            CapabilitySet::authorized([NodeCapability::SynchronousCommunication]),
            UtcTimestamp::parse('2026-01-01T00:00:00Z'),
            UtcTimestamp::parse('2027-01-01T00:00:00Z'),
        );
        $local = new LocalWorkload($credential, $private, new Rs256Signer($keyId, $private), 'mesh-http/2', 'mesh');
        $signed = (new \Gemvc\Mesh\Docs\Retrieval\MeshWorkloadRequestSigner($local, new FixedClock()))->sign(new ServiceId('catalog'), '/docs/openapi.json');
        $names = array_map(static fn (array $header): string => strtolower($header[0]), $signed->headers);
        self::assertContains(strtolower(MeshHttpHeaders::WORKLOAD_TOKEN), $names);
        self::assertNotContains('authorization', $names);
        self::assertMatchesRegularExpression('/\Av2\|http\|[a-f0-9]{64}\z/', $signed->requestBinding);
    }

    public function testPublicationGuardSeparatesAuthenticationFromAuthorization(): void
    {
        $descriptor = DocumentationDescriptor::fromArray([
            'descriptor_version' => 1,
            'service_id' => 'catalog',
            'path' => '/docs/openapi.json',
            'api_version' => '2026.1',
            'openapi_version' => '3.1.0',
        ]);
        $caller = new VerifiedWorkloadContext(new NetworkId('net'), new ServiceId('stranger'), new InstanceId('stranger-1'), new CredentialId('stranger-cred'));
        $guard = new DocumentationPublicationGuard(new DocumentationAccessList([new ServiceId('ledger')]));
        try {
            $guard->assertMayRead($descriptor, $caller, false);
            self::fail('expected denial');
        } catch (AuthorizationDenied $exception) {
            self::assertStringNotContainsString(self::SECRET, $exception->getMessage());
        }
        $allowed = new VerifiedWorkloadContext(new NetworkId('net'), new ServiceId('ledger'), new InstanceId('ledger-1'), new CredentialId('ledger-cred'));
        $guard->assertMayRead($descriptor, $allowed, false);
        $public = DocumentationDescriptor::fromArray([
            'descriptor_version' => 1,
            'service_id' => 'catalog',
            'path' => '/docs/openapi.json',
            'api_version' => '2026.1',
            'openapi_version' => '3.1.0',
            'visibility' => 'public',
        ]);
        self::assertSame(DocumentationVisibility::Public, $public->visibility);
        $publicDenied = false;
        try {
            $guard->assertMayRead($public, $caller, false);
        } catch (AuthorizationDenied) {
            $publicDenied = true;
        }
        self::assertTrue($publicDenied);
        $guard->assertMayRead($public, $caller, true);
    }

    public function testRealResponseVerifierRejectsAMissingProof(): void
    {
        $pem = '';
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertTrue(openssl_pkey_export($key, $pem));
        $anchor = Rs256TrustAnchors::create(new KeyId('issuer-key'), $details['key']);
        $verifier = new HttpResponseVerifier(new UnusedDirectory(), new UnusedRevocations(), $anchor);
        $body = $this->document('3.1.0', '2026.1') . self::SECRET;
        $transport = new RecordingRoundTrip($this->response($body));
        $check = new \Gemvc\Mesh\Docs\Retrieval\MeshHttpResponseCheck($verifier, new FixedClock());

        $this->expectFailure(
            DocumentationRetrievalFailure::ResponseAuthentication,
            fn () => $this->retriever($transport, $check)->retrieve($this->peer('https://10.1.2.3:8443', ['10.1.2.3'], $body)),
        );
        unset($pem);
    }

    public function testTransportCapIsStillFiveMebibytes(): void
    {
        $constant = (new \ReflectionClass(CurlHttpTransport::class))->getReflectionConstant('MAX_RESPONSE_BYTES');
        self::assertNotFalse($constant);
        self::assertSame(5242880, $constant->getValue());
        self::assertSame(1048576, DirectDocumentationRetriever::MAX_BODY_BYTES);
    }

    private function retriever(
        HttpRoundTrip $transport,
        ?DocumentationResponseCheck $responses = null,
        ?DocumentationRequestSigner $signer = null,
        ?DestinationMembershipCheck $membership = null,
    ): DirectDocumentationRetriever {
        return new DirectDocumentationRetriever(
            $signer ?? new FixedSigner(),
            $membership ?? new AllowingMembership(),
            $responses ?? new AcceptingResponseCheck(),
            $transport,
            new FixedClock(),
        );
    }

    /** @param list<string> $pins */
    private function peer(string $origin, array $pins, string $body): DirectDocumentationPeer
    {
        return new DirectDocumentationPeer(
            new NetworkId('net'),
            $this->instance($origin),
            $this->policy($origin, $pins),
            $this->descriptor($body),
        );
    }

    private function instance(string $origin): InstanceRecord
    {
        return new InstanceRecord(
            new ServiceId('catalog'),
            new InstanceId('catalog-1'),
            new Revision(1),
            $origin,
            UtcTimestamp::parse('2026-12-14T12:00:00Z'),
        );
    }

    /** @param list<string> $pins */
    private function policy(string $origin, array $pins): TransportPolicy
    {
        return new TransportPolicy(new ServiceId('catalog'), new InstanceId('catalog-1'), $origin, false, null, $pins);
    }

    private function descriptor(string $body): DocumentationDescriptor
    {
        return DocumentationDescriptor::fromArray([
            'descriptor_version' => 1,
            'service_id' => 'catalog',
            'path' => '/docs/openapi.json',
            'api_version' => '2026.1',
            'openapi_version' => '3.1.0',
            'fingerprint' => hash('sha256', $body),
        ]);
    }

    private function document(string $openapi, string $version): string
    {
        return '{"openapi":"' . $openapi . '","info":{"title":"Catalog","version":"' . $version . '"},"paths":{"/catalog/list":{}}}';
    }

    private function response(string $body): RawHttpResponse
    {
        return new RawHttpResponse(200, [['content-type', 'application/vnd.oai.openapi+json'], ['content-length', (string) strlen($body)]], $body);
    }

    private function expectFailure(DocumentationRetrievalFailure $failure, callable $call): void
    {
        try {
            $call();
            self::fail('expected ' . $failure->value);
        } catch (DocumentationRetrievalException $exception) {
            self::assertSame($failure, $exception->failure);
            self::assertStringNotContainsString(self::SECRET, $exception->getMessage());
        }
    }
}

final class FixedClock implements InstantClock
{
    public function now(): UtcTimestamp
    {
        return UtcTimestamp::parse('2026-12-14T12:00:00Z');
    }
}

final class FixedSigner implements DocumentationRequestSigner
{
    public function sign(ServiceId $destination, string $path): SignedDocumentationRequest
    {
        $payload = new ApplicationPayload('', 'application/vnd.oai.openapi+json');

        return new SignedDocumentationRequest(
            [['x-gemvc-workload-token', 'proof']],
            $payload,
            'mesh/catalog',
            str_repeat('ab', 32),
            '0123456789abcdef',
        );
    }
}

final class BearerSigner implements DocumentationRequestSigner
{
    public function sign(ServiceId $destination, string $path): SignedDocumentationRequest
    {
        $payload = new ApplicationPayload('', 'application/vnd.oai.openapi+json');

        return new SignedDocumentationRequest(
            [['authorization', 'Bearer consumer-token'], ['x-gemvc-workload-token', 'proof']],
            $payload,
            'mesh/catalog',
            str_repeat('ab', 32),
            '0123456789abcdef',
        );
    }
}

final class AllowingMembership implements DestinationMembershipCheck
{
    public function assertSendable(NetworkId $network, InstanceRecord $instance, UtcTimestamp $now): void
    {
    }
}

final class DenyingMembership implements DestinationMembershipCheck
{
    public function assertSendable(NetworkId $network, InstanceRecord $instance, UtcTimestamp $now): void
    {
        throw new AuthenticationFailed('membership denied');
    }
}

final class AcceptingResponseCheck implements DocumentationResponseCheck
{
    public function assertAuthentic(
        RawHttpResponse $raw,
        ApplicationPayload $payload,
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        InstanceRecord $instance,
    ): void {
    }
}

final class RejectingResponseCheck implements DocumentationResponseCheck
{
    public function assertAuthentic(
        RawHttpResponse $raw,
        ApplicationPayload $payload,
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        InstanceRecord $instance,
    ): void {
        throw new AuthenticationFailed('response proof rejected');
    }
}

final class RecordingRoundTrip implements HttpRoundTrip
{
    public int $calls = 0;

    /** @var list<string> */
    public array $urls = [];

    /** @var list<string> */
    public array $methods = [];

    /** @var list<list<string>> */
    public array $pins = [];

    /** @var list<list<string>> */
    public array $resolvePins = [];

    /** @var list<int> */
    public array $limits = [];

    /** @var list<bool> */
    public array $https = [];

    public function __construct(private readonly RawHttpResponse $response)
    {
    }

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        $this->calls++;
        $this->urls[] = $request->url;
        $this->methods[] = $request->method;
        $this->pins[] = $request->allowedPeerAddresses;
        $this->resolvePins[] = $request->resolvePins;
        $this->limits[] = $request->maxResponseBytes;
        $this->https[] = $request->https;
        $names = array_map(static fn (array $header): string => strtolower($header[0]), $request->headers);
        if (!in_array('accept-encoding', $names, true)) {
            throw new \RuntimeException('Documentation retrieval did not request identity encoding.');
        }

        return $this->response;
    }
}

final class UnusedDirectory implements MembershipDirectory
{
    public function find(NetworkId $network, CredentialId $id): ?StoredMembership
    {
        throw new \RuntimeException('unused');
    }

    public function findByCredential(CredentialId $id): ?StoredMembership
    {
        throw new \RuntimeException('unused');
    }

    public function save(MembershipCredential $credential, SignedDocument $document, string $publicPem): void
    {
        throw new \RuntimeException('unused');
    }
}

final class UnusedRevocations implements NetworkRevocationSource
{
    public function observe(MembershipCredential $credential, UtcTimestamp $now): ScopedRevocation
    {
        throw new \RuntimeException('unused');
    }
}

final class ThrowingRoundTrip implements HttpRoundTrip
{
    public function __construct(private readonly \Throwable $error)
    {
    }

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        throw $this->error;
    }
}
