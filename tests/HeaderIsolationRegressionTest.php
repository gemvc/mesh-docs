<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Tests;

require_once __DIR__ . '/DirectRetrievalTest.php';

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationPeer;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationRetriever;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalException;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalFailure;
use Gemvc\Mesh\Docs\Retrieval\MeshHttpResponseCheck;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use PHPUnit\Framework\TestCase;

/**
 * Real cURL through the documentation retriever. Proof checks use {@see HttpResponseVerifier}.
 */
final class HeaderIsolationRegressionTest extends TestCase
{
    public function testInterimOnlyProofDoesNotAuthenticateTheDocument(): void
    {
        $result = $this->retrieve(
            "HTTP/1.1 100 Continue\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": interim-only-document\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": interim-only-proof\r\n\r\n"
            . "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n",
            2,
        );

        self::assertSame(DocumentationRetrievalFailure::ResponseAuthentication, $result['failure']->failure);
        self::assertStringNotContainsString('interim-only-proof', $result['failure']->getMessage());
        self::assertSame(1048576, $result['limit']);
    }

    public function testTrailerOnlyProofDoesNotAuthenticateTheDocument(): void
    {
        $result = $this->retrieve(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            . "2\r\nBB\r\n0\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": trailer-only-document\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": trailer-only-proof\r\n\r\n",
            0,
        );

        self::assertSame(DocumentationRetrievalFailure::ResponseAuthentication, $result['failure']->failure);
        self::assertStringNotContainsString('trailer-only-proof', $result['failure']->getMessage());
    }

    public function testDuplicateFinalProofsDoNotAuthenticateTheDocument(): void
    {
        $result = $this->retrieve(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": proof-document-a\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": proof-document-b\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": proof-signature-a\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": proof-signature-b\r\n\r\n",
            2,
        );

        self::assertSame(DocumentationRetrievalFailure::ResponseAuthentication, $result['failure']->failure);
        self::assertStringNotContainsString('proof-document-a', $result['failure']->getMessage());
        self::assertStringNotContainsString('proof-signature-b', $result['failure']->getMessage());
    }

    /**
     * @return array{failure: DocumentationRetrievalException, limit: int}
     */
    private function retrieve(string $prefix, int $bodyBytes): array
    {
        $root = sys_get_temp_dir() . '/mesh-docs-headers-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $port = $this->port();
        $prefixPath = $root . '/prefix.http';
        file_put_contents($prefixPath, $prefix);
        $logPath = $root . '/server.log';
        $handle = proc_open(
            [PHP_BINARY, __DIR__ . '/Support/limit-server.php'],
            [['pipe', 'r'], ['file', $logPath, 'w'], ['file', $logPath, 'a']],
            $pipes,
            null,
            [
                'PATH' => (string) getenv('PATH'),
                'GEMVC_LIMIT_PORT' => (string) $port,
                'GEMVC_BODY_BYTES' => (string) $bodyBytes,
                'GEMVC_RESULT_FILE' => $root . '/result.json',
                'GEMVC_PREFIX_FILE' => $prefixPath,
            ],
        );
        if (!is_resource($handle)) {
            $this->wipe($root);
            self::fail('limit server did not start');
        }
        fclose($pipes[0]);
        $observer = new LimitObservingTransport(new CurlHttpTransport());
        try {
            $this->waitReady($logPath);
            $origin = 'http://127.0.0.1:' . $port;
            $retriever = new DirectDocumentationRetriever(
                new FixedSigner(),
                new AllowingMembership(),
                new MeshHttpResponseCheck($this->verifier(), new FixedClock()),
                $observer,
                new FixedClock(),
            );
            $retriever->retrieve(new DirectDocumentationPeer(
                new NetworkId('net'),
                new InstanceRecord(new ServiceId('catalog'), new InstanceId('catalog-1'), new Revision(1), $origin, UtcTimestamp::parse('2026-12-14T12:00:00Z')),
                new TransportPolicy(new ServiceId('catalog'), new InstanceId('catalog-1'), $origin, true, null, ['127.0.0.1']),
                DocumentationDescriptor::fromArray([
                    'descriptor_version' => 1,
                    'service_id' => 'catalog',
                    'path' => '/docs/openapi.json',
                    'api_version' => '2026.1',
                    'openapi_version' => '3.1.0',
                    'visibility' => 'public',
                ]),
            ), 10.0);
            self::fail('isolated response was returned as a document');
        } catch (DocumentationRetrievalException $exception) {
            $request = $observer->request;
            self::assertInstanceOf(OutboundHttpRequest::class, $request);

            return ['failure' => $exception, 'limit' => $request->maxResponseBytes];
        } finally {
            proc_terminate($handle, 15);
            proc_close($handle);
            $this->wipe($root);
        }
    }

    private function verifier(): HttpResponseVerifier
    {
        $pem = '';
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertTrue(openssl_pkey_export($key, $pem));

        return new HttpResponseVerifier(new UnusedDirectory(), new UnusedRevocations(), Rs256TrustAnchors::create(new KeyId('issuer-key'), $details['key']));
    }

    private function waitReady(string $logPath): void
    {
        $deadline = microtime(true) + 8.0;
        while (microtime(true) < $deadline) {
            $log = is_file($logPath) ? file_get_contents($logPath) : false;
            if (is_string($log) && str_contains($log, 'ready')) {
                return;
            }
            usleep(20_000);
        }
        self::fail('limit server did not become ready');
    }

    private function port(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($socket === false) {
            self::fail(is_string($errstr) ? $errstr : 'port was not allocated');
        }
        $name = stream_socket_get_name($socket, false);
        fclose($socket);
        if (!is_string($name) || preg_match('/:(\d+)$/', $name, $matches) !== 1) {
            self::fail('port was not allocated');
        }

        return (int) $matches[1];
    }

    private function wipe(string $root): void
    {
        foreach (glob($root . '/*') ?: [] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        if (is_dir($root)) {
            rmdir($root);
        }
    }
}

final class LimitObservingTransport implements HttpRoundTrip
{
    public ?OutboundHttpRequest $request = null;

    public function __construct(private readonly CurlHttpTransport $transport)
    {
    }

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        $this->request = $request;

        return $this->transport->execute($request);
    }
}
