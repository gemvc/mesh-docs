<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Tests;

require_once __DIR__ . '/DirectRetrievalTest.php';

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Docs\Publication\AuthorizedDocumentationRead;
use Gemvc\Mesh\Docs\Publication\DocumentationAccessList;
use Gemvc\Mesh\Docs\Publication\DocumentationInboundAuthorizer;
use Gemvc\Mesh\Docs\Publication\DocumentationPublicationGuard;
use Gemvc\Mesh\Docs\Publication\DocumentationResponseSigner;
use Gemvc\Mesh\Docs\Publication\PublicationChannel;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationPeer;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationRetriever;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalException;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalFailure;
use Gemvc\Mesh\Docs\Retrieval\MeshDestinationMembershipCheck;
use Gemvc\Mesh\Docs\Retrieval\MeshHttpResponseCheck;
use Gemvc\Mesh\Docs\Retrieval\MeshWorkloadRequestSigner;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Invoke\DestinationMembershipIndex;
use Gemvc\Mesh\Http\Invoke\DestinationTrust;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator;
use PHPUnit\Framework\TestCase;

/**
 * Real HTTPS retrieval. Authentication, membership, and response verification are the production classes.
 * Registry and Aggregator are not part of this path.
 */
final class AuthenticatedRetrievalQualificationTest extends TestCase
{
    private const DOCUMENT = '{"openapi":"3.1.0","info":{"title":"Catalog","version":"2026.1"},"paths":{}}';

    public function testSuccessfulRetrievalReturnsTheExactSignedDocument(): void
    {
        $enrolled = $this->enroll();
        $observed = $this->exchange($enrolled, 'ok', self::DOCUMENT, hash('sha256', self::DOCUMENT));

        self::assertSame(self::DOCUMENT, $observed['bytes']);
        self::assertSame('catalog', $observed['service']);
        self::assertSame(hash('sha256', self::DOCUMENT), hash('sha256', $observed['bytes']));
        self::assertSame('ledger', $observed['server']['caller']);
        self::assertSame('/docs/openapi.json', $observed['server']['path']);
        self::assertTrue($observed['server']['authenticated']);
        self::assertTrue($observed['server']['authorized']);
        self::assertTrue($observed['server']['released']);
        self::assertFalse(class_exists(\Gemvc\Mesh\Registry\ServiceRegistry::class));
    }

    public function testAuthorizationDenialDoesNotReleaseTheDocument(): void
    {
        $failure = $this->exchange($this->enroll(), 'deny', self::DOCUMENT, hash('sha256', self::DOCUMENT));

        self::assertSame(DocumentationRetrievalFailure::Unauthorized, $failure['failure']);
        self::assertTrue($failure['server']['authenticated']);
        self::assertFalse($failure['server']['authorized']);
        self::assertFalse($failure['server']['released']);
        self::assertSame('', $failure['server']['body']);
    }

    public function testWrongResponseIdentityIsRejected(): void
    {
        $failure = $this->exchange($this->enroll(), 'wrong', self::DOCUMENT, hash('sha256', self::DOCUMENT));

        self::assertSame(DocumentationRetrievalFailure::ResponseAuthentication, $failure['failure']);
        self::assertSame('ledger', $failure['server']['signed_as']);
        self::assertStringNotContainsString('Catalog', $failure['message']);
    }

    public function testMismatchedResponseProofIsRejected(): void
    {
        $failure = $this->exchange($this->enroll(), 'mismatch', self::DOCUMENT, hash('sha256', self::DOCUMENT));

        self::assertSame(DocumentationRetrievalFailure::ResponseAuthentication, $failure['failure']);
        self::assertStringNotContainsString('Catalog', $failure['message']);
    }

    public function testFingerprintMustMatchTheExactBytes(): void
    {
        $failure = $this->exchange($this->enroll(), 'ok', self::DOCUMENT, str_repeat('ab', 32));

        self::assertSame(DocumentationRetrievalFailure::FingerprintMismatch, $failure['failure']);
        self::assertStringNotContainsString(self::DOCUMENT, $failure['message']);
    }

    public function testCleartextListenerIgnoresForwardedProtocolHeaders(): void
    {
        $enrolled = $this->enroll();
        $port = $this->port();
        $result = sys_get_temp_dir() . '/mesh-docs-e2e-' . bin2hex(random_bytes(8)) . '.json';
        $server = stream_socket_server('tcp://127.0.0.1:' . $port, $errno, $errstr);
        if ($server === false) {
            self::fail(is_string($errstr) && $errstr !== '' ? $errstr : 'cleartext socket did not bind');
        }
        $pid = pcntl_fork();
        if ($pid === -1) {
            fclose($server);
            self::fail('publication process did not start');
        }
        if ($pid === 0) {
            $this->serve($server, $enrolled, self::DOCUMENT, 'cleartext', $result, false);
            exit(0);
        }
        fclose($server);
        try {
            $signed = (new MeshWorkloadRequestSigner($enrolled->ledger, new FixedClock()))->sign(new ServiceId('catalog'), '/docs/openapi.json');
            $headers = $signed->headers;
            $headers[] = ['X-Forwarded-Proto', 'https'];
            $headers[] = ['Forwarded', 'proto=https'];
            $raw = (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'http://127.0.0.1:' . $port . '/docs/openapi.json',
                $headers,
                '',
                5.0,
                false,
                null,
                ['127.0.0.1'],
                [],
            ));
            self::assertSame(403, $raw->status);
            self::assertSame('', $raw->body);
            self::assertStringNotContainsString(self::DOCUMENT, $raw->body);
        } finally {
            $status = 0;
            pcntl_waitpid($pid, $status);
        }
        $serverResult = $this->readResult($result);

        self::assertTrue($serverResult['authenticated']);
        self::assertTrue($serverResult['authorized']);
        self::assertFalse($serverResult['released']);
        self::assertSame('tls-required', $serverResult['reason']);
        self::assertTrue($serverResult['forwarded']);
        self::assertSame('', $serverResult['body']);
    }

    /**
     * @return array{bytes: string, service: string, failure: ?DocumentationRetrievalFailure, message: string, server: array{caller: string, path: string, authenticated: bool, authorized: bool, released: bool, signed_as: string, reason: string, body: string, forwarded: bool}}
     */
    private function exchange(EnrolledWorkloads $enrolled, string $mode, string $document, string $fingerprint): array
    {
        $root = sys_get_temp_dir() . '/mesh-docs-e2e-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $cert = $this->certificate($root, 'catalog.mesh.test');
        $port = $this->port();
        $result = $root . '/result.json';
        $context = stream_context_create([
            'ssl' => [
                'local_cert' => $cert['cert'],
                'local_pk' => $cert['key'],
                'allow_self_signed' => false,
                'verify_peer' => false,
                'verify_peer_name' => false,
            ],
        ]);
        $server = stream_socket_server(
            'tls://127.0.0.1:' . $port,
            $errno,
            $errstr,
            STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
            $context,
        );
        if ($server === false) {
            $this->wipe($root);
            self::fail(is_string($errstr) && $errstr !== '' ? $errstr : 'TLS listener did not bind');
        }
        $pid = pcntl_fork();
        if ($pid === -1) {
            fclose($server);
            $this->wipe($root);
            self::fail('publication process did not start');
        }
        if ($pid === 0) {
            $this->serve($server, $enrolled, $document, $mode, $result, true);
            exit(0);
        }
        fclose($server);
        $bytes = '';
        $service = '';
        $failure = null;
        $message = '';
        try {
            $origin = 'https://catalog.mesh.test:' . $port;
            $retriever = new DirectDocumentationRetriever(
                new MeshWorkloadRequestSigner($enrolled->ledger, new FixedClock()),
                new MeshDestinationMembershipCheck($enrolled->trust),
                new MeshHttpResponseCheck($enrolled->verifier, new FixedClock()),
                new CurlHttpTransport(),
                new FixedClock(),
            );
            $retrieved = $retriever->retrieve(new DirectDocumentationPeer(
                $enrolled->network,
                new InstanceRecord(new ServiceId('catalog'), new InstanceId('catalog-1'), new Revision(1), $origin, UtcTimestamp::parse('2026-12-14T12:00:00Z')),
                new TransportPolicy(new ServiceId('catalog'), new InstanceId('catalog-1'), $origin, false, $cert['ca'], ['127.0.0.1']),
                DocumentationDescriptor::fromArray([
                    'descriptor_version' => 1,
                    'service_id' => 'catalog',
                    'path' => '/docs/openapi.json',
                    'api_version' => '2026.1',
                    'openapi_version' => '3.1.0',
                    'visibility' => 'workload',
                    'fingerprint' => $fingerprint,
                ]),
            ), 8.0);
            $bytes = $retrieved->bytes;
            $service = $retrieved->document->serviceId->value;
        } catch (DocumentationRetrievalException $exception) {
            $failure = $exception->failure;
            $message = $exception->getMessage();
        } finally {
            $status = 0;
            pcntl_waitpid($pid, $status);
            $serverResult = $this->readResult($result);
            $this->wipe($root);
        }

        return [
            'bytes' => $bytes,
            'service' => $service,
            'failure' => $failure,
            'message' => $message,
            'server' => $serverResult,
        ];
    }

    private function serve(mixed $socket, EnrolledWorkloads $enrolled, string $document, string $mode, string $result, bool $https): void
    {
        $record = [
            'caller' => '',
            'path' => '',
            'authenticated' => false,
            'authorized' => false,
            'released' => false,
            'signed_as' => '',
            'reason' => 'closed',
            'body' => '',
            'forwarded' => false,
        ];
        if (!is_resource($socket)) {
            file_put_contents($result, json_encode($record, JSON_THROW_ON_ERROR));

            return;
        }
        $client = @stream_socket_accept($socket, 8);
        fclose($socket);
        if (!is_resource($client)) {
            file_put_contents($result, json_encode($record, JSON_THROW_ON_ERROR));

            return;
        }
        $request = $this->readRequest($client);
        $record['path'] = $request['path'];
        $record['forwarded'] = $this->hasForwardedProtocol($request['headers']);
        $allowed = $mode === 'deny' ? [] : [new ServiceId('ledger')];
        $authorizer = new DocumentationInboundAuthorizer(
            new Rs256WorkloadAuthenticator($enrolled->directory, $enrolled->issuer, new QualificationRevocation(), new InMemoryReplayGuard()),
            new DocumentationPublicationGuard(new DocumentationAccessList($allowed)),
            $enrolled->network,
            new ServiceId('catalog'),
            'mesh://acme/catalog',
            new FixedClock(),
            false,
        );
        $channel = $https ? PublicationChannel::localTlsListener() : PublicationChannel::localCleartextListener();
        try {
            $read = $authorizer->authorize(
                DocumentationDescriptor::fromArray([
                    'descriptor_version' => 1,
                    'service_id' => 'catalog',
                    'path' => '/docs/openapi.json',
                    'api_version' => '2026.1',
                    'openapi_version' => '3.1.0',
                    'visibility' => 'workload',
                ]),
                $request['method'],
                $request['path'],
                [],
                $request['headers'],
                $request['body'],
                $channel,
            );
            $record['authenticated'] = true;
            $record['authorized'] = true;
            $record['caller'] = $read->caller->serviceId->value;
            $payload = new ApplicationPayload($document, 'application/vnd.oai.openapi+json');
            if ($mode === 'wrong') {
                $headers = (new DocumentationResponseSigner($enrolled->ledger))->sign($read, $payload);
                $record['signed_as'] = 'ledger';
            } elseif ($mode === 'mismatch') {
                $headers = $this->mismatched($enrolled->catalog, $read, $payload);
                $record['signed_as'] = 'catalog';
            } else {
                $headers = (new DocumentationResponseSigner($enrolled->catalog))->sign($read, $payload);
                $record['signed_as'] = 'catalog';
            }
            $record['released'] = true;
            $record['reason'] = 'released';
            $record['body'] = $document;
            $this->respond($client, 200, $headers, $document);
        } catch (AuthenticationFailed) {
            $record['reason'] = 'unauthenticated';
            $this->respond($client, 401, [], '');
        } catch (AuthorizationDenied $exception) {
            $record['authenticated'] = true;
            $record['reason'] = $exception->getMessage() === 'Workload-restricted documentation requires the local TLS listener.'
                ? 'tls-required'
                : 'denied';
            $record['authorized'] = $record['reason'] === 'tls-required';
            $this->respond($client, 403, [], '');
        }
        fclose($client);
        file_put_contents($result, json_encode($record, JSON_THROW_ON_ERROR));
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    private function hasForwardedProtocol(array $headers): bool
    {
        foreach ($headers as $header) {
            $name = strtolower($header[0]);
            if ($name === 'x-forwarded-proto' || $name === 'forwarded') {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    private function mismatched(LocalWorkload $catalog, AuthorizedDocumentationRead $read, ApplicationPayload $payload): array
    {
        $credential = $catalog->credential;
        $statement = HttpResponseStatement::fromPayload(
            $read->audience,
            $read->requestBinding,
            '0000000000000000',
            $credential->networkId,
            $credential->serviceId,
            $credential->instanceId,
            $credential->credentialId,
            200,
            $payload,
        );
        $json = $statement->canonicalJson();
        $signature = $catalog->signer->sign($json, new KeyId($credential->publicKeyId->value));
        $headers = \Gemvc\Mesh\Http\Payload\ContentMetadata::requestHeaders($payload, []);
        $headers[] = [MeshHttpHeaders::RESPONSE_DOCUMENT, $json];
        $headers[] = [MeshHttpHeaders::RESPONSE_SIGNATURE, $signature->detachedJws];

        return $headers;
    }

    /**
     * @return array{method: string, path: string, headers: list<array{0: string, 1: string}>, body: string}
     */
    private function readRequest(mixed $client): array
    {
        $raw = '';
        while (is_resource($client) && !str_contains($raw, "\r\n\r\n") && strlen($raw) < 65536) {
            $chunk = fread($client, 2048);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $raw .= $chunk;
        }
        $split = explode("\r\n\r\n", $raw, 2);
        $head = $split[0];
        $body = $split[1] ?? '';
        $lines = explode("\r\n", $head);
        $start = explode(' ', $lines[0], 3);
        $headers = [];
        $length = 0;
        foreach (array_slice($lines, 1) as $line) {
            $pair = explode(':', $line, 2);
            if (count($pair) !== 2) {
                continue;
            }
            $headers[] = [trim($pair[0]), trim($pair[1])];
            if (strtolower($pair[0]) === 'content-length' && ctype_digit(trim($pair[1]))) {
                $length = (int) trim($pair[1]);
            }
        }
        while (is_resource($client) && strlen($body) < $length && strlen($body) < 1048576) {
            $chunk = fread($client, 2048);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $body .= $chunk;
        }

        return [
            'method' => $start[0],
            'path' => $start[1] ?? '',
            'headers' => $headers,
            'body' => substr($body, 0, $length),
        ];
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    private function respond(mixed $client, int $status, array $headers, string $body): void
    {
        if (!is_resource($client)) {
            return;
        }
        $text = 'HTTP/1.1 ' . $status . ($status === 200 ? ' OK' : ' No') . "\r\n";
        if ($headers === []) {
            $text .= "Content-Length: 0\r\n";
        }
        foreach ($headers as $header) {
            $text .= $header[0] . ': ' . $header[1] . "\r\n";
        }
        fwrite($client, $text . "Connection: close\r\n\r\n" . $body);
    }

    private function enroll(): EnrolledWorkloads
    {
        $clock = new FixedClock();
        $issuerKey = $this->rsa();
        $catalogKey = $this->rsa();
        $ledgerKey = $this->rsa();
        $issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), $issuerKey['public']);
        $directory = new InMemoryMembershipDirectory($issuer);
        $enrollment = new Rs256Enrollment(
            new RsaPrivateKey($issuerKey['private']),
            $issuer,
            new QualificationAuthorizer(),
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $directory,
            new QualificationRevocation(),
            $clock,
            3600,
        );
        $network = new NetworkId('acme');
        $catalog = $this->member($enrollment, $network, new ServiceId('catalog'), new InstanceId('catalog-1'), $catalogKey);
        $ledger = $this->member($enrollment, $network, new ServiceId('ledger'), new InstanceId('ledger-1'), $ledgerKey);
        $index = new DestinationMembershipIndex();
        $index->remember($catalog->credential);

        return new EnrolledWorkloads(
            $network,
            $issuer,
            $directory,
            $catalog,
            $ledger,
            new DestinationTrust($directory, new QualificationRevocation(), $issuer, $index),
            new HttpResponseVerifier($directory, new QualificationRevocation(), $issuer),
        );
    }

    /**
     * @param array{private: string, public: string} $material
     */
    private function member(
        Rs256Enrollment $enrollment,
        NetworkId $network,
        ServiceId $service,
        InstanceId $instance,
        array $material,
    ): LocalWorkload {
        $private = new RsaPrivateKey($material['private']);
        $keyId = MemberKeyId::fromPublicPem($material['public']);
        $challenge = $enrollment->issueChallenge($network, $service, $instance, $keyId);
        $result = $enrollment->enroll(
            new EnrollmentRequest($network, $service, $instance, $keyId, new PublicMaterial($material['public']), $challenge),
            (new Rs256Signer($keyId, $private))->sign($challenge, $keyId),
        );
        $credential = CanonicalMembership::decode($result->document->payloadJson);

        return new LocalWorkload($credential, $private, new Rs256Signer($keyId, $private), 'docs-1', 'mesh://acme');
    }

    /**
     * @return array{private: string, public: string}
     */
    private function rsa(): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($key === false) {
            self::fail('RSA key generation failed');
        }
        $private = '';
        $exported = openssl_pkey_export($key, $private);
        $details = openssl_pkey_get_details($key);
        $public = is_array($details) ? ($details['key'] ?? null) : null;
        if ($exported !== true || $private === '' || !is_string($public) || !str_contains($public, 'PUBLIC KEY')) {
            self::fail('RSA key generation failed');
        }

        return ['private' => $private, 'public' => $public];
    }

    /**
     * @return array{ca: string, cert: string, key: string}
     */
    private function certificate(string $dir, string $hostname): array
    {
        $caKey = $dir . '/ca.key';
        $ca = $dir . '/ca.crt';
        $serverKey = $dir . '/server.key';
        $csr = $dir . '/server.csr';
        $cert = $dir . '/server.crt';
        $ext = $dir . '/san.cnf';
        file_put_contents($ext, "subjectAltName=DNS:" . $hostname . "\n");
        $this->openssl(['genrsa', '-out', $caKey, '2048']);
        $this->openssl(['req', '-x509', '-new', '-nodes', '-key', $caKey, '-sha256', '-days', '1', '-out', $ca, '-subj', '/CN=mesh-docs-test-ca']);
        $this->openssl(['genrsa', '-out', $serverKey, '2048']);
        $this->openssl(['req', '-new', '-key', $serverKey, '-out', $csr, '-subj', '/CN=' . $hostname]);
        $this->openssl(['x509', '-req', '-in', $csr, '-CA', $ca, '-CAkey', $caKey, '-CAcreateserial', '-out', $cert, '-days', '1', '-sha256', '-extfile', $ext]);

        return ['ca' => $ca, 'cert' => $cert, 'key' => $serverKey];
    }

    /** @param list<string> $args */
    private function openssl(array $args): void
    {
        $proc = proc_open(array_merge(['openssl'], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            self::fail('openssl could not start');
        }
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        if ($code !== 0) {
            self::fail('openssl failed: ' . (is_string($err) ? $err : ''));
        }
    }

    private function port(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($socket === false) {
            self::fail(is_string($errstr) && $errstr !== '' ? $errstr : 'port was not allocated');
        }
        $name = stream_socket_get_name($socket, false);
        fclose($socket);
        if (!is_string($name) || preg_match('/:(\d+)$/', $name, $matches) !== 1) {
            self::fail('port was not allocated');
        }

        return (int) $matches[1];
    }

    /**
     * @return array{caller: string, path: string, authenticated: bool, authorized: bool, released: bool, signed_as: string, reason: string, body: string, forwarded: bool}
     */
    private function readResult(string $path): array
    {
        $raw = is_file($path) ? file_get_contents($path) : false;
        if (is_file($path)) {
            unlink($path);
        }
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded)) {
            self::fail('publication fixture wrote no result');
        }
        foreach (['caller', 'path', 'signed_as', 'reason', 'body'] as $field) {
            if (!is_string($decoded[$field] ?? null)) {
                self::fail('publication fixture result is incomplete');
            }
        }
        foreach (['authenticated', 'authorized', 'released', 'forwarded'] as $field) {
            if (!is_bool($decoded[$field] ?? null)) {
                self::fail('publication fixture result is incomplete');
            }
        }

        return [
            'caller' => $decoded['caller'],
            'path' => $decoded['path'],
            'authenticated' => $decoded['authenticated'],
            'authorized' => $decoded['authorized'],
            'released' => $decoded['released'],
            'signed_as' => $decoded['signed_as'],
            'reason' => $decoded['reason'],
            'body' => $decoded['body'],
            'forwarded' => $decoded['forwarded'],
        ];
    }

    private function wipe(string $root): void
    {
        foreach (glob($root . '/*') ?: [] as $file) {
            if (is_file($file)) {
                $size = filesize($file);
                if (is_int($size) && $size > 0) {
                    file_put_contents($file, str_repeat("\0", $size));
                }
                unlink($file);
            }
        }
        if (is_dir($root)) {
            rmdir($root);
        }
    }
}

final class EnrolledWorkloads
{
    public function __construct(
        public NetworkId $network,
        public \Gemvc\Mesh\Contracts\Identity\TrustAnchor $issuer,
        public InMemoryMembershipDirectory $directory,
        public LocalWorkload $catalog,
        public LocalWorkload $ledger,
        public DestinationTrust $trust,
        public HttpResponseVerifier $verifier,
    ) {
    }
}

final class QualificationAuthorizer implements \Gemvc\Mesh\Identity\Enrollment\EnrollmentAuthorizer
{
    public function grant(EnrollmentRequest $request): array
    {
        return [NodeCapability::Business, NodeCapability::SynchronousCommunication];
    }

    public function permitRenewal(\Gemvc\Mesh\Contracts\Identity\MembershipCredential $current): void
    {
    }
}

final class QualificationRevocation implements \Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource
{
    public function observe(\Gemvc\Mesh\Contracts\Identity\MembershipCredential $credential, UtcTimestamp $now): \Gemvc\Mesh\Identity\Enrollment\ScopedRevocation
    {
        $freshUntil = UtcTimestamp::parse(
            $now->instant->setTimestamp($now->instant->getTimestamp() + 60)->format('Y-m-d\TH:i:s\Z')
        );

        return new \Gemvc\Mesh\Identity\Enrollment\ScopedRevocation(
            $credential->networkId,
            new \Gemvc\Mesh\Contracts\Security\RevocationObservation(
                \Gemvc\Mesh\Contracts\Security\RevocationObservationKind::Absent,
                $now,
                $freshUntil,
                null,
            ),
        );
    }
}
