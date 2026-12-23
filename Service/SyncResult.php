<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

use Element119\MageVulnDbChecker\Model\Matcher\Finding;

class SyncResult
{
    public function __construct(
        public readonly int $total,
        public readonly array $findings,
        public readonly array $newFindings
    ) {}
}
