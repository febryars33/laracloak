<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

interface Discovery
{
    /**
     * @return array<string, mixed>
     */
    public function document(): array;

    public function issuer(): string;

    public function endpoint(string $key): string;
}
