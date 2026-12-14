<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Docs\Retrieval;

/**
 * A retrieval failure. The message names the outcome only.
 * It does not include document bytes, tokens, or peer URLs.
 */
final class DocumentationRetrievalException extends \RuntimeException
{
    public function __construct(public readonly DocumentationRetrievalFailure $failure)
    {
        parent::__construct('Documentation retrieval failed: ' . $failure->value);
    }
}
