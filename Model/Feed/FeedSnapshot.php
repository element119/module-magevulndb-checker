<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Feed;

use Element119\MageVulnDbChecker\Model\Advisory;

class FeedSnapshot
{
    public const SOURCE_YAML = 'yaml';
    public const SOURCE_CSV = 'csv';

    public function __construct(
        public readonly string $source,
        public readonly string $fetchedAt,
        public readonly array $advisories,
        public readonly bool $fresh
    ) {}
}
