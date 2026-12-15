<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Tests;

require_once __DIR__ . '/DirectRetrievalTest.php';

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptorSet;
use Gemvc\Mesh\Contracts\Exception\NoSuitableInstanceException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Manifest\ServiceDefinition;
use Gemvc\Mesh\Contracts\Manifest\TransportKind;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Registry\RegistryReader;
use Gemvc\Mesh\Contracts\Registry\RegistrySnapshot;
use Gemvc\Mesh\Contracts\Registry\ServiceView;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Docs\Catalog\DocumentationCatalog;
use Gemvc\Mesh\Docs\Catalog\DocumentationCatalogFailure;
use Gemvc\Mesh\Docs\Catalog\DocumentationCatalogLimits;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationPeer;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationRetriever;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use PHPUnit\Framework\TestCase;

final class DocumentationCatalogTest extends TestCase
{
    private const SECRET = 'P93_HIDDEN_DOCUMENT';

    public function testEmptySelectionIsACompleteCatalog(): void
    {
        $transport = new CatalogRoundTrip([]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), []);

        self::assertTrue($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame([], $result->diagnostics);
        self::assertNull($result->federatedDocument());
        self::assertSame(0, $transport->calls);
        self::assertFalse(class_exists(\Gemvc\Mesh\Registry\Local\LocalRegistry::class));
    }

    public function testOneDocumentKeepsTheExactBytes(): void
    {
        $body = $this->body('Billing');
        $transport = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body),
        ]);

        self::assertTrue($result->complete);
        self::assertSame($body, $result->documents[0]->bytes);
        self::assertSame('billing', $result->federatedDocument()?->services[0]->serviceId->value);
        self::assertSame(1, $transport->calls);
        self::assertSame(1048576, $transport->limits[0]);
    }

    public function testDocumentsAreOrderedByServiceId(): void
    {
        $billing = $this->body('Billing');
        $catalog = $this->body('Catalog');
        $transport = new CatalogRoundTrip([
            'https://10.2.2.2:8443/docs/openapi.json' => $this->response($catalog),
            'https://10.1.2.3:8443/docs/openapi.json' => $this->response($billing),
        ]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [
            $this->peer('catalog', 'catalog-1', 'https://10.2.2.2:8443', $catalog),
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $billing),
        ]);

        self::assertSame(['billing', 'catalog'], $this->ids($result->documents));
        self::assertSame([
            'https://10.1.2.3:8443/docs/openapi.json',
            'https://10.2.2.2:8443/docs/openapi.json',
        ], $transport->urls);
        self::assertSame($billing, $result->documents[0]->bytes);
        self::assertSame($catalog, $result->documents[1]->bytes);
    }

    public function testPartialFailureKeepsTheSuccessfulDocumentOnly(): void
    {
        $billing = $this->body('Billing');
        $transport = new CatalogRoundTrip([
            'https://10.1.2.3:8443/docs/openapi.json' => $this->response($billing),
            'https://10.2.2.2:8443/docs/openapi.json' => $this->response(self::SECRET, 401),
        ]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [
            $this->peer('catalog', 'catalog-1', 'https://10.2.2.2:8443', $this->body('Catalog')),
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $billing),
        ]);

        self::assertFalse($result->complete);
        self::assertSame([$billing], array_map(static fn ($document) => $document->bytes, $result->documents));
        self::assertSame(DocumentationCatalogFailure::Unauthorized, $result->diagnostics[0]->failure);
        self::assertSame('catalog', $result->diagnostics[0]->serviceId);
        self::assertNull($result->federatedDocument());
        self::assertStringNotContainsString(self::SECRET, $this->diagnosticText($result->diagnostics));
    }

    public function testCompleteRetrievalFailureKeepsNoDocuments(): void
    {
        $transport = new CatalogRoundTrip([
            'https://10.1.2.3:8443/docs/openapi.json' => $this->response('nope', 404),
        ]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $this->body('Billing')),
        ]);

        self::assertFalse($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame(DocumentationCatalogFailure::Missing, $result->diagnostics[0]->failure);
    }

    public function testExactDuplicatePeersAreFetchedOnce(): void
    {
        $body = $this->body('Billing');
        $peer = $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body);
        $transport = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [$peer, $peer]);

        self::assertTrue($result->complete);
        self::assertSame(1, $transport->calls);
        self::assertCount(1, $result->documents);
    }

    public function testConflictingDescriptorsAreNotChosen(): void
    {
        $body = $this->body('Billing');
        $other = $this->body('Billing', '2026.2');
        $transport = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body),
            $this->peer('billing', 'billing-2', 'https://10.1.2.4:8443', $other),
        ]);

        self::assertFalse($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame(DocumentationCatalogFailure::Conflict, $result->diagnostics[0]->failure);
        self::assertSame(0, $transport->calls);
    }

    public function testAPeerOutsideTheNetworkIsNotFetched(): void
    {
        $body = $this->body('Billing');
        $transport = new CatalogRoundTrip(['https://10.9.9.9:8443/docs/openapi.json' => $this->response($body)]);
        $foreign = $this->peer('billing', 'billing-1', 'https://10.9.9.9:8443', $body, 'other-net');
        $result = $this->catalog($transport)->collect(new NetworkId('net'), [$foreign]);

        self::assertFalse($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame(DocumentationCatalogFailure::OutsideScope, $result->diagnostics[0]->failure);
        self::assertSame('billing', $result->diagnostics[0]->serviceId);
        self::assertSame(0, $transport->calls);
        self::assertStringNotContainsString('other-net', $this->diagnosticText($result->diagnostics));
        self::assertStringNotContainsString('10.9.9.9', $this->diagnosticText($result->diagnostics));
    }

    public function testPeerLimitPerformsNoRetrieval(): void
    {
        $body = $this->body('Billing');
        $transport = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $catalog = new DocumentationCatalog($this->retriever($transport), new FixedClock(), new DocumentationCatalogLimits(1, 1000, 1.0, 1.0));
        $result = $catalog->collect(new NetworkId('net'), [
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body),
            $this->peer('catalog', 'catalog-1', 'https://10.2.2.2:8443', $this->body('Catalog')),
        ]);

        self::assertFalse($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame(DocumentationCatalogFailure::PeerLimit, $result->diagnostics[0]->failure);
        self::assertNull($result->diagnostics[0]->serviceId);
        self::assertSame(0, $transport->calls);
    }

    public function testAggregateLimitKeepsEarlierDocumentsAndStops(): void
    {
        $billing = $this->body('Billing');
        $catalog = $this->body('Catalog');
        $ledger = $this->body('Ledger');
        $transport = new CatalogRoundTrip([
            'https://10.1.2.3:8443/docs/openapi.json' => $this->response($billing),
            'https://10.2.2.2:8443/docs/openapi.json' => $this->response($catalog),
            'https://10.3.3.3:8443/docs/openapi.json' => $this->response($ledger),
        ]);
        $limits = new DocumentationCatalogLimits(16, strlen($billing), 5.0, 2.0);
        $result = (new DocumentationCatalog($this->retriever($transport), new FixedClock(), $limits))->collect(new NetworkId('net'), [
            $this->peer('ledger', 'ledger-1', 'https://10.3.3.3:8443', $ledger),
            $this->peer('catalog', 'catalog-1', 'https://10.2.2.2:8443', $catalog),
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $billing),
        ]);

        self::assertFalse($result->complete);
        self::assertSame(['billing'], $this->ids($result->documents));
        self::assertSame(DocumentationCatalogFailure::AggregateLimit, $result->diagnostics[0]->failure);
        self::assertSame([
            'https://10.1.2.3:8443/docs/openapi.json',
            'https://10.2.2.2:8443/docs/openapi.json',
        ], $transport->urls);
    }

    public function testDeadlineStopsLaterPeers(): void
    {
        $billing = $this->body('Billing');
        $transport = new CatalogRoundTrip([
            'https://10.1.2.3:8443/docs/openapi.json' => $this->response($billing),
            'https://10.2.2.2:8443/docs/openapi.json' => $this->response($this->body('Catalog')),
        ], 250000);
        $limits = new DocumentationCatalogLimits(16, 4194304, 0.2, 0.2);
        $result = (new DocumentationCatalog($this->retriever($transport), new FixedClock(), $limits))->collect(new NetworkId('net'), [
            $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $billing),
            $this->peer('catalog', 'catalog-1', 'https://10.2.2.2:8443', $this->body('Catalog')),
        ]);

        self::assertFalse($result->complete);
        self::assertSame(['billing'], $this->ids($result->documents));
        self::assertSame(DocumentationCatalogFailure::Deadline, $result->diagnostics[0]->failure);
        self::assertSame(1, $transport->calls);
    }

    public function testALaterCallDoesNotReuseAnEarlierResult(): void
    {
        $body = $this->body('Billing');
        $peer = $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body);
        $open = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $first = $this->catalog($open)->collect(new NetworkId('net'), [$peer]);
        $closed = new CatalogRoundTrip([]);
        $second = (new DocumentationCatalog(
            new DirectDocumentationRetriever(new FixedSigner(), new DenyingMembership(), new AcceptingResponseCheck(), $closed, new FixedClock()),
            new FixedClock(),
        ))->collect(new NetworkId('net'), [$peer]);

        self::assertSame($body, $first->documents[0]->bytes);
        self::assertSame([], $second->documents);
        self::assertSame(DocumentationCatalogFailure::Authentication, $second->diagnostics[0]->failure);
        self::assertSame(0, $closed->calls);
    }

    public function testRegistryDiscoveryRetrievesTheSingleInstance(): void
    {
        $body = $this->body('Billing');
        $peer = $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body);
        $registry = new MapRegistry([
            'billing' => new ServiceView($this->definition('net', 'billing'), [$peer->instance]),
        ]);
        $transport = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $result = $this->catalog($transport)->collectFromRegistry(
            new NetworkId('net'),
            $registry,
            new DocumentationDescriptorSet([$peer->descriptor]),
            [$peer->policy],
        );

        self::assertTrue($result->complete);
        self::assertSame($body, $result->documents[0]->bytes);
        self::assertSame(['https://10.1.2.3:8443/docs/openapi.json'], $transport->urls);
        self::assertSame(1, $registry->lookups);
    }

    public function testRegistryDiscoverySkipsMissingConflictsAndForeignNetworks(): void
    {
        $body = $this->body('Billing');
        $peer = $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body);
        $catalogBody = $this->body('Catalog');
        $catalog = $this->peer('catalog', 'catalog-1', 'https://10.2.2.2:8443', $catalogBody);
        $second = $this->peer('catalog', 'catalog-2', 'https://10.2.2.3:8443', $catalogBody);
        $ledger = $this->peer('ledger', 'ledger-1', 'https://10.3.3.3:8443', $this->body('Ledger'), 'other-net');
        $registry = new MapRegistry([
            'billing' => new ServiceView($this->definition('net', 'billing'), [$peer->instance]),
            'catalog' => new ServiceView($this->definition('net', 'catalog'), [$catalog->instance, $second->instance]),
            'ledger' => new ServiceView($this->definition('other-net', 'ledger'), [$ledger->instance]),
        ]);
        $transport = new CatalogRoundTrip([
            'https://10.1.2.3:8443/docs/openapi.json' => $this->response($body),
        ]);
        $result = $this->catalog($transport)->collectFromRegistry(
            new NetworkId('net'),
            $registry,
            new DocumentationDescriptorSet([
                $this->descriptor('audit', $this->body('Audit')),
                $catalog->descriptor,
                $ledger->descriptor,
                $peer->descriptor,
            ]),
            [$peer->policy],
        );

        self::assertFalse($result->complete);
        self::assertSame(['billing'], $this->ids($result->documents));
        self::assertSame(['https://10.1.2.3:8443/docs/openapi.json'], $transport->urls);
        self::assertSame(
            [
                DocumentationCatalogFailure::Missing,
                DocumentationCatalogFailure::Conflict,
                DocumentationCatalogFailure::OutsideScope,
            ],
            array_map(static fn ($diagnostic) => $diagnostic->failure, $result->diagnostics),
        );
        self::assertSame(['audit', 'catalog', 'ledger'], array_map(static fn ($diagnostic) => $diagnostic->serviceId, $result->diagnostics));
    }

    public function testEmptyRegistrySelectionDoesNotLookUpServices(): void
    {
        $registry = new MapRegistry([]);
        $result = $this->catalog(new CatalogRoundTrip([]))->collectFromRegistry(
            new NetworkId('net'),
            $registry,
            new DocumentationDescriptorSet([]),
            [],
        );

        self::assertTrue($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame(0, $registry->lookups);
    }

    public function testAMissingPolicyDoesNotInventADestination(): void
    {
        $body = $this->body('Billing');
        $peer = $this->peer('billing', 'billing-1', 'https://10.1.2.3:8443', $body);
        $registry = new MapRegistry([
            'billing' => new ServiceView($this->definition('net', 'billing'), [$peer->instance]),
        ]);
        $transport = new CatalogRoundTrip(['https://10.1.2.3:8443/docs/openapi.json' => $this->response($body)]);
        $result = $this->catalog($transport)->collectFromRegistry(
            new NetworkId('net'),
            $registry,
            new DocumentationDescriptorSet([$peer->descriptor]),
            [],
        );

        self::assertFalse($result->complete);
        self::assertSame([], $result->documents);
        self::assertSame(DocumentationCatalogFailure::InvalidDestination, $result->diagnostics[0]->failure);
        self::assertSame(0, $transport->calls);
    }

    private function catalog(CatalogRoundTrip $transport): DocumentationCatalog
    {
        return new DocumentationCatalog($this->retriever($transport), new FixedClock());
    }

    private function retriever(HttpRoundTrip $transport): DirectDocumentationRetriever
    {
        return new DirectDocumentationRetriever(
            new FixedSigner(),
            new AllowingMembership(),
            new AcceptingResponseCheck(),
            $transport,
            new FixedClock(),
        );
    }

    private function peer(string $service, string $instance, string $origin, string $body, string $network = 'net'): DirectDocumentationPeer
    {
        return new DirectDocumentationPeer(
            new NetworkId($network),
            new InstanceRecord(new ServiceId($service), new InstanceId($instance), new Revision(1), $origin, UtcTimestamp::parse('2026-12-14T12:00:00Z')),
            new TransportPolicy(new ServiceId($service), new InstanceId($instance), $origin, false, null, [parse_url($origin, PHP_URL_HOST) ?: '127.0.0.1']),
            $this->descriptor($service, $body),
        );
    }

    private function descriptor(string $service, string $body, string $version = '2026.1'): DocumentationDescriptor
    {
        return DocumentationDescriptor::fromArray([
            'descriptor_version' => 1,
            'service_id' => $service,
            'path' => '/docs/openapi.json',
            'api_version' => $version,
            'openapi_version' => '3.1.0',
            'fingerprint' => hash('sha256', $body),
        ]);
    }

    private function body(string $title, string $version = '2026.1'): string
    {
        return '{"openapi":"3.1.0","info":{"title":"' . $title . '","version":"' . $version . '"},"paths":{"/' . strtolower($title) . '/list":{}}}';
    }

    private function response(string $body, int $status = 200): RawHttpResponse
    {
        return new RawHttpResponse($status, [['content-type', 'application/vnd.oai.openapi+json'], ['content-length', (string) strlen($body)]], $body);
    }

    private function definition(string $network, string $service): ServiceDefinition
    {
        return new ServiceDefinition(
            2,
            new NetworkId($network),
            new ServiceId($service),
            '2026.1',
            new Revision(1),
            UtcTimestamp::parse('2026-12-13T00:00:00Z'),
            UtcTimestamp::parse('2026-12-14T00:00:00Z'),
            [TransportKind::Http],
            [],
            [],
            [],
            [new TrustAnchor(new KeyId('issuer-1'), 'RS256', new PublicMaterial("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n"))],
        );
    }

    /**
     * @param list<\Gemvc\Mesh\Docs\Retrieval\RetrievedOpenApiDocument> $documents
     * @return list<string>
     */
    private function ids(array $documents): array
    {
        return array_map(static fn ($document): string => $document->document->serviceId->value, $documents);
    }

    /** @param list<\Gemvc\Mesh\Docs\Catalog\DocumentationCatalogDiagnostic> $diagnostics */
    private function diagnosticText(array $diagnostics): string
    {
        $text = '';
        foreach ($diagnostics as $diagnostic) {
            $text .= ($diagnostic->serviceId ?? '') . ' ' . $diagnostic->failure->value;
        }

        return $text;
    }
}

final class CatalogRoundTrip implements HttpRoundTrip
{
    public int $calls = 0;

    /** @var list<string> */
    public array $urls = [];

    /** @var list<int> */
    public array $limits = [];

    /** @param array<string, RawHttpResponse> $responses */
    public function __construct(private readonly array $responses, private readonly int $delayMicroseconds = 0)
    {
    }

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        $this->calls++;
        $this->urls[] = $request->url;
        $this->limits[] = $request->maxResponseBytes;
        if ($this->delayMicroseconds > 0) {
            usleep($this->delayMicroseconds);
        }
        $names = array_map(static fn (array $header): string => strtolower($header[0]), $request->headers);
        if (!in_array('accept-encoding', $names, true)) {
            throw new \RuntimeException('Documentation retrieval did not request identity encoding.');
        }

        return $this->responses[$request->url] ?? $this->responses[array_key_first($this->responses)] ?? new RawHttpResponse(404, [], '');
    }
}

final class MapRegistry implements RegistryReader
{
    public int $lookups = 0;

    /** @param array<string, ServiceView> $views */
    public function __construct(private readonly array $views)
    {
    }

    public function lookup(ServiceId $serviceId): ServiceView
    {
        $this->lookups++;
        return $this->views[$serviceId->value] ?? throw new NoSuitableInstanceException('missing');
    }

    public function snapshot(): RegistrySnapshot
    {
        throw new \RuntimeException('The catalog must not snapshot the registry.');
    }
}
