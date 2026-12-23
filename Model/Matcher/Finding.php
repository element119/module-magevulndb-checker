<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Matcher;

use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledModule;

class Finding
{
    public const MATCH_VERSION = 'version_match';
    public const MATCH_UNKNOWN = 'version_unknown';
    public const MATCH_NAME_ONLY = 'name_only';

    public function __construct(
        public readonly InstalledModule $module,
        public readonly Advisory $advisory,
        public readonly string $matchType
    ) {}
}
