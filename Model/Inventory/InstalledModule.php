<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Inventory;

class InstalledModule
{
    public function __construct(
        public readonly string $name,
        public readonly bool $enabled,
        public readonly ?string $packageName,
        public readonly ?string $version
    ) {}
}
