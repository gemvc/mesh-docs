<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Catalog;

use Gemvc\Mesh\Contracts\Documentation\FederatedDocument;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Docs\Retrieval\RetrievedOpenApiDocument;

/**
 * Documents accepted for one network during one build.
 *
 * Complete means every selected in-scope peer was accepted and no limit stopped the build.
 * It does not mean every service in the network was discovered.
 * An empty complete result means the caller selected no peers.
 */
final readonly class DocumentationCatalogResult
{
    /**
     * @param list<RetrievedOpenApiDocument> $documents
     * @param list<DocumentationCatalogDiagnostic> $diagnostics
     */
    public function __construct(
        public NetworkId $networkId,
        public array $documents,
        public array $diagnostics,
        public UtcTimestamp $generatedAt,
        public bool $complete,
    ) {
        if ($complete && $diagnostics !== []) {
            throw new InvalidContractException('A complete catalog has no diagnostics.');
        }
    }

    /**
     * A nonempty complete catalog as separate service documents.
     * A partial or empty catalog is not presented as a federated document.
     */
    public function federatedDocument(): ?FederatedDocument
    {
        if (!$this->complete || $this->documents === []) {
            return null;
        }
        $services = [];
        foreach ($this->documents as $document) {
            $services[] = $document->document;
        }

        return new FederatedDocument($services, $this->generatedAt);
    }
}
