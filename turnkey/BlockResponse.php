<?php

declare(strict_types=1);

namespace Doxa;

/**
 * A tiny response value object used only as a last resort — when the Laravel middleware runs somewhere
 * neither Illuminate\Http\Response nor Symfony's HttpFoundation Response exists (chiefly the test
 * suite). In a real Laravel app one of those is always present and is returned instead.
 */
final class BlockResponse
{
    /** @param array<string,string> $headers */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    public function getStatusCode(): int
    {
        return $this->status;
    }

    /** @return array<string,string> */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    public function getContent(): string
    {
        return $this->body;
    }

    public function __toString(): string
    {
        return $this->body;
    }
}
