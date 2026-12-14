<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Tests;

require_once __DIR__ . '/DirectRetrievalTest.php';

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationPeer;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationRetriever;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalException;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalFailure;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use PHPUnit\Framework\TestCase;

/**
 * Production {@see DirectDocumentationRetriever} over real cURL.
 * Response proofs in this file are the rejecting double. The body limit is not.
 * The client Oversized failure is the size boundary. A short tail can still
 * land in the kernel socket buffer after cURL aborts, so server completion
 * is not the qualification.
 */
final class CurlRetrievalLimitTest extends TestCase
{
    public function testProductionPathAbortsAboveOneMebibyteOnRealCurl(): void
    {
        $observed = $this->runTransfer(1048576 + 65536, new RejectingResponseCheck());

        self::assertSame(DocumentationRetrievalFailure::Oversized, $observed['failure']);
        self::assertGreaterThan(0, $observed['bytes_written']);
        self::assertSame(1048576, $observed['limit']);
        self::assertSame([], $observed['resolve_pins']);
        self::assertSame(['127.0.0.1'], $observed['peer_pins']);
        self::assertFalse($observed['https']);
        self::assertStringNotContainsString('P92_SECRET', $observed['message']);
    }

    public function testProductionPathReceivesExactlyOneMebibyteBeforeResponseAuthentication(): void
    {
        $observed = $this->runTransfer(1048576, new RejectingResponseCheck());

        self::assertSame(DocumentationRetrievalFailure::ResponseAuthentication, $observed['failure']);
        self::assertTrue($observed['completed']);
        self::assertSame(1048576, $observed['limit']);
    }

    /**
     * @return array{failure: DocumentationRetrievalFailure, completed: bool, bytes_written: int, limit: int, resolve_pins: list<string>, peer_pins: list<string>, https: bool, message: string, port: int}
     */
    private function runTransfer(int $bodyBytes, RejectingResponseCheck $responses): array
    {
        $root = sys_get_temp_dir() . '/mesh-docs-limit-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $port = $this->port();
        $resultPath = $root . '/result.json';
        $logPath = $root . '/server.log';
        $command = [PHP_BINARY, __DIR__ . '/Support/limit-server.php'];
        $env = [
            'GEMVC_LIMIT_PORT' => (string) $port,
            'GEMVC_BODY_BYTES' => (string) $bodyBytes,
            'GEMVC_RESULT_FILE' => $resultPath,
        ];
        foreach (['PATH', 'HOME', 'TMPDIR'] as $name) {
            $value = getenv($name);
            if (is_string($value) && $value !== '') {
                $env[$name] = $value;
            }
        }
        $handle = proc_open($command, [['pipe', 'r'], ['file', $logPath, 'w'], ['file', $logPath, 'a']], $pipes, null, $env);
        if (!is_resource($handle)) {
            $this->wipe($root);
            self::fail('limit server did not start');
        }
        fclose($pipes[0]);
        $proxy = [
            'HTTP_PROXY' => getenv('HTTP_PROXY'),
            'HTTPS_PROXY' => getenv('HTTPS_PROXY'),
            'http_proxy' => getenv('http_proxy'),
            'https_proxy' => getenv('https_proxy'),
        ];
        putenv('HTTP_PROXY=http://127.0.0.1:9');
        putenv('HTTPS_PROXY=http://127.0.0.1:9');
        putenv('http_proxy=http://127.0.0.1:9');
        putenv('https_proxy=http://127.0.0.1:9');
        try {
            $this->waitReady($logPath);
            $observer = new ObservingTransport(new CurlHttpTransport());
            $origin = 'http://127.0.0.1:' . $port;
            $peer = new DirectDocumentationPeer(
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
            );
            $retriever = new DirectDocumentationRetriever(
                new FixedSigner(),
                new AllowingMembership(),
                $responses,
                $observer,
                new FixedClock(),
            );
            try {
                $retriever->retrieve($peer, 20.0);
                self::fail('retrieval returned a document');
            } catch (DocumentationRetrievalException $exception) {
                $server = $this->observe($resultPath);
                $request = $observer->request;
                self::assertInstanceOf(OutboundHttpRequest::class, $request);

                return [
                    'failure' => $exception->failure,
                    'completed' => $server['completed'],
                    'bytes_written' => $server['bytes_written'],
                    'limit' => $request->maxResponseBytes,
                    'resolve_pins' => $request->resolvePins,
                    'peer_pins' => $request->allowedPeerAddresses,
                    'https' => $request->https,
                    'message' => $exception->getMessage(),
                    'port' => $port,
                ];
            }
        } finally {
            foreach ($proxy as $name => $value) {
                if (is_string($value) && $value !== '') {
                    putenv($name . '=' . $value);
                } else {
                    putenv($name);
                }
            }
            proc_terminate($handle, 15);
            proc_close($handle);
            $this->wipe($root);
        }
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

    /**
     * @return array{completed: bool, bytes_written: int}
     */
    private function observe(string $path): array
    {
        $deadline = microtime(true) + 8.0;
        while (microtime(true) < $deadline) {
            $raw = is_file($path) ? file_get_contents($path) : false;
            if (is_string($raw) && $raw !== '') {
                $decoded = json_decode($raw, true);
                if (is_array($decoded) && is_bool($decoded['completed'] ?? null) && is_int($decoded['bytes_written'] ?? null)) {
                    return ['completed' => $decoded['completed'], 'bytes_written' => $decoded['bytes_written']];
                }
            }
            usleep(20_000);
        }
        self::fail('limit server did not record the transfer');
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

final class ObservingTransport implements HttpRoundTrip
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
