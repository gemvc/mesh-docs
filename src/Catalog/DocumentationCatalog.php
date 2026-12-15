<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Catalog;

use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptor;
use Gemvc\Mesh\Contracts\Documentation\DocumentationDescriptorSet;
use Gemvc\Mesh\Contracts\Exception\NoSuitableInstanceException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Registry\RegistryReader;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationPeer;
use Gemvc\Mesh\Docs\Retrieval\DirectDocumentationRetriever;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalException;
use Gemvc\Mesh\Docs\Retrieval\DocumentationRetrievalFailure;
use Gemvc\Mesh\Docs\Retrieval\RetrievedOpenApiDocument;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Identity\Clock\InstantClock;

/**
 * Sequential catalog of separate OpenAPI documents.
 *
 * Peers are explicit, or one registry instance is paired with a descriptor the caller already holds.
 * The registry is not required and is not asked for a network-wide inventory.
 */
final readonly class DocumentationCatalog
{
    public function __construct(
        private DirectDocumentationRetriever $retriever,
        private InstantClock $clock,
        private DocumentationCatalogLimits $limits = new DocumentationCatalogLimits(),
    ) {
    }

    /** @param list<DirectDocumentationPeer> $peers */
    public function collect(NetworkId $network, array $peers): DocumentationCatalogResult
    {
        if (count($peers) > $this->limits->maxPeers) {
            return $this->finish($network, [], [
                new DocumentationCatalogDiagnostic(null, DocumentationCatalogFailure::PeerLimit),
            ]);
        }

        [$selected, $diagnostics] = $this->select($network, $peers);

        return $this->retrieve($network, $selected, $diagnostics);
    }

    /**
     * Pair caller-supplied descriptors with the single registry instance of that service.
     * Descriptors are not read from the registry. Policies still choose the authorized address.
     *
     * @param list<TransportPolicy> $policies
     */
    public function collectFromRegistry(
        NetworkId $network,
        RegistryReader $registry,
        DocumentationDescriptorSet $descriptors,
        array $policies,
    ): DocumentationCatalogResult {
        if (count($descriptors->descriptors) > $this->limits->maxPeers) {
            return $this->finish($network, [], [
                new DocumentationCatalogDiagnostic(null, DocumentationCatalogFailure::PeerLimit),
            ]);
        }

        $ordered = $descriptors->descriptors;
        usort(
            $ordered,
            static fn (DocumentationDescriptor $left, DocumentationDescriptor $right): int => strcmp($left->serviceId->value, $right->serviceId->value),
        );
        $peers = [];
        $diagnostics = [];
        foreach ($ordered as $descriptor) {
            $resolved = $this->resolve($network, $registry, $descriptor, $policies);
            if ($resolved instanceof DocumentationCatalogDiagnostic) {
                $diagnostics[] = $resolved;
                continue;
            }
            $peers[] = $resolved;
        }
        $result = $this->collect($network, $peers);
        if ($diagnostics === []) {
            return $result;
        }

        return $this->finish($network, $result->documents, $this->sorted(array_merge($result->diagnostics, $diagnostics)));
    }

    /**
     * @param list<DirectDocumentationPeer> $peers
     * @return array{0: list<DirectDocumentationPeer>, 1: list<DocumentationCatalogDiagnostic>}
     */
    private function select(NetworkId $network, array $peers): array
    {
        /** @var array<string, list<DirectDocumentationPeer>> $groups */
        $groups = [];
        $diagnostics = [];
        foreach ($peers as $peer) {
            if ($peer->networkId->value !== $network->value) {
                $diagnostics[] = new DocumentationCatalogDiagnostic($peer->instance->serviceId->value, DocumentationCatalogFailure::OutsideScope);
                continue;
            }
            $groups[$peer->instance->serviceId->value][] = $peer;
        }
        ksort($groups, SORT_STRING);
        $selected = [];
        foreach ($groups as $serviceId => $group) {
            $chosen = $this->onePeer($serviceId, $group);
            if ($chosen instanceof DocumentationCatalogDiagnostic) {
                $diagnostics[] = $chosen;
                continue;
            }
            $selected[] = $chosen;
        }

        return [$selected, $diagnostics];
    }

    /** @param list<DirectDocumentationPeer> $group */
    private function onePeer(string $serviceId, array $group): DirectDocumentationPeer|DocumentationCatalogDiagnostic
    {
        $signature = $this->signature($group[0]);
        foreach ($group as $peer) {
            if ($this->signature($peer) !== $signature) {
                return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::Conflict);
            }
        }
        $peer = $group[0];
        if (
            $peer->descriptor->serviceId->value !== $peer->instance->serviceId->value
            || $peer->policy->serviceId->value !== $peer->instance->serviceId->value
            || $peer->policy->instanceId->value !== $peer->instance->instanceId->value
            || $peer->policy->baseUrl !== $peer->instance->baseUrl
        ) {
            return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::Conflict);
        }

        return $peer;
    }

    private function signature(DirectDocumentationPeer $peer): string
    {
        $encoded = json_encode($peer->descriptor->toArray());

        return $peer->instance->instanceId->value . "\n" . $peer->instance->baseUrl . "\n" . (is_string($encoded) ? $encoded : '');
    }

    /**
     * @param list<DirectDocumentationPeer> $peers
     * @param list<DocumentationCatalogDiagnostic> $diagnostics
     */
    private function retrieve(NetworkId $network, array $peers, array $diagnostics): DocumentationCatalogResult
    {
        $started = microtime(true);
        $accepted = [];
        $bytes = 0;
        foreach ($peers as $peer) {
            $remaining = $this->limits->deadlineSeconds - (microtime(true) - $started);
            if ($remaining <= 0) {
                $diagnostics[] = new DocumentationCatalogDiagnostic(null, DocumentationCatalogFailure::Deadline);
                break;
            }
            try {
                $retrieved = $this->retriever->retrieve($peer, min($this->limits->peerDeadlineSeconds, $remaining));
            } catch (DocumentationRetrievalException $exception) {
                $diagnostics[] = new DocumentationCatalogDiagnostic(
                    $peer->instance->serviceId->value,
                    $this->mapFailure($exception->failure),
                );
                continue;
            }
            $size = strlen($retrieved->bytes);
            if ($bytes + $size > $this->limits->maxAggregateBytes) {
                $diagnostics[] = new DocumentationCatalogDiagnostic(null, DocumentationCatalogFailure::AggregateLimit);
                break;
            }
            $bytes += $size;
            $accepted[] = $retrieved;
        }

        return $this->finish($network, $accepted, $diagnostics);
    }

    /**
     * @param list<TransportPolicy> $policies
     */
    private function resolve(
        NetworkId $network,
        RegistryReader $registry,
        DocumentationDescriptor $descriptor,
        array $policies,
    ): DirectDocumentationPeer|DocumentationCatalogDiagnostic {
        $serviceId = $descriptor->serviceId->value;
        try {
            $view = $registry->lookup($descriptor->serviceId);
        } catch (NoSuitableInstanceException) {
            return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::Missing);
        }
        if ($view->definition->networkId->value !== $network->value || $view->definition->serviceId->value !== $serviceId) {
            return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::OutsideScope);
        }
        if (count($view->instances) !== 1) {
            return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::Conflict);
        }
        $instance = $view->instances[0];
        if ($instance->serviceId->value !== $serviceId) {
            return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::Conflict);
        }
        $policy = $this->policyFor($policies, $instance);
        if ($policy === null) {
            return new DocumentationCatalogDiagnostic($serviceId, DocumentationCatalogFailure::InvalidDestination);
        }

        return new DirectDocumentationPeer($network, $instance, $policy, $descriptor);
    }

    /** @param list<TransportPolicy> $policies */
    private function policyFor(array $policies, InstanceRecord $instance): ?TransportPolicy
    {
        $found = null;
        foreach ($policies as $policy) {
            if ($policy->instanceId->value !== $instance->instanceId->value) {
                continue;
            }
            if ($policy->serviceId->value !== $instance->serviceId->value || $policy->baseUrl !== $instance->baseUrl) {
                continue;
            }
            if ($found !== null) {
                return null;
            }
            $found = $policy;
        }

        return $found;
    }

    private function mapFailure(DocumentationRetrievalFailure $failure): DocumentationCatalogFailure
    {
        return match ($failure) {
            DocumentationRetrievalFailure::Missing => DocumentationCatalogFailure::Missing,
            DocumentationRetrievalFailure::Unauthorized => DocumentationCatalogFailure::Unauthorized,
            DocumentationRetrievalFailure::Authentication => DocumentationCatalogFailure::Authentication,
            DocumentationRetrievalFailure::IdentityMismatch => DocumentationCatalogFailure::Conflict,
            DocumentationRetrievalFailure::InvalidDestination, DocumentationRetrievalFailure::Redirect => DocumentationCatalogFailure::InvalidDestination,
            DocumentationRetrievalFailure::ResponseAuthentication => DocumentationCatalogFailure::ResponseAuthentication,
            DocumentationRetrievalFailure::Timeout => DocumentationCatalogFailure::Timeout,
            DocumentationRetrievalFailure::Transport => DocumentationCatalogFailure::Transport,
            DocumentationRetrievalFailure::Oversized => DocumentationCatalogFailure::Oversized,
            DocumentationRetrievalFailure::MediaType, DocumentationRetrievalFailure::Malformed => DocumentationCatalogFailure::InvalidOpenApi,
            DocumentationRetrievalFailure::VersionMismatch => DocumentationCatalogFailure::VersionMismatch,
            DocumentationRetrievalFailure::FingerprintMismatch => DocumentationCatalogFailure::FingerprintMismatch,
        };
    }

    /**
     * @param list<RetrievedOpenApiDocument> $documents
     * @param list<DocumentationCatalogDiagnostic> $diagnostics
     */
    private function finish(NetworkId $network, array $documents, array $diagnostics): DocumentationCatalogResult
    {
        $diagnostics = $this->sorted($diagnostics);

        return new DocumentationCatalogResult($network, $documents, $diagnostics, $this->clock->now(), $diagnostics === []);
    }

    /**
     * @param list<DocumentationCatalogDiagnostic> $diagnostics
     * @return list<DocumentationCatalogDiagnostic>
     */
    private function sorted(array $diagnostics): array
    {
        usort(
            $diagnostics,
            static function (DocumentationCatalogDiagnostic $left, DocumentationCatalogDiagnostic $right): int {
                $byService = strcmp($left->serviceId ?? '', $right->serviceId ?? '');
                if ($byService !== 0) {
                    return $byService;
                }

                return strcmp($left->failure->value, $right->failure->value);
            },
        );

        return $diagnostics;
    }
}
