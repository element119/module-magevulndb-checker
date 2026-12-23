<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

class ScanResult
{
    public function __construct(
        public readonly bool $success,
        public readonly ?string $feedSource,
        public readonly bool $feedFresh,
        public readonly int $advisoryCount,
        public readonly int $pendingCount,
        public readonly int $findingCount,
        public readonly int $newFindingCount,
        public readonly string $message
    ) {}

    public function toArray(): array
    {
        return get_object_vars($this);
    }
}
