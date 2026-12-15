<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Catalog;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;

/**
 * Bounds for one catalog build. The per-document cap stays in the retriever.
 */
final readonly class DocumentationCatalogLimits
{
    public const DEFAULT_MAX_PEERS = 16;

    public const DEFAULT_MAX_AGGREGATE_BYTES = 4194304;

    public const DEFAULT_DEADLINE_SECONDS = 10.0;

    public const DEFAULT_PEER_DEADLINE_SECONDS = 2.0;

    public function __construct(
        public int $maxPeers = self::DEFAULT_MAX_PEERS,
        public int $maxAggregateBytes = self::DEFAULT_MAX_AGGREGATE_BYTES,
        public float $deadlineSeconds = self::DEFAULT_DEADLINE_SECONDS,
        public float $peerDeadlineSeconds = self::DEFAULT_PEER_DEADLINE_SECONDS,
    ) {
        if ($maxPeers < 1 || $maxPeers > 64) {
            throw new InvalidContractException('Catalog peer limit is out of range.');
        }
        if ($maxAggregateBytes < 1 || $maxAggregateBytes > 16777216) {
            throw new InvalidContractException('Catalog byte limit is out of range.');
        }
        if ($deadlineSeconds <= 0 || $deadlineSeconds > 60) {
            throw new InvalidContractException('Catalog deadline is out of range.');
        }
        if ($peerDeadlineSeconds <= 0 || $peerDeadlineSeconds > $deadlineSeconds) {
            throw new InvalidContractException('Peer deadline must fit inside the catalog deadline.');
        }
    }
}
