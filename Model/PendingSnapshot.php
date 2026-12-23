<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model;

class PendingSnapshot
{
    public function __construct(
        public readonly array $advisories,
        public readonly int $fetchedAt,
        public readonly bool $fresh
    ) {}
}
