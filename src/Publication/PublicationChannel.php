<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Publication;

/**
 * The listener that accepted the documentation connection.
 *
 * The application constructs this from the socket it opened.
 * Forwarded-protocol headers are not a source for this value.
 */
final readonly class PublicationChannel
{
    private function __construct(private bool $https)
    {
    }

    public static function localTlsListener(): self
    {
        return new self(true);
    }

    public static function localCleartextListener(): self
    {
        return new self(false);
    }

    public function isHttps(): bool
    {
        return $this->https;
    }
}
