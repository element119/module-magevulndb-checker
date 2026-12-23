<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Inventory;

use Composer\InstalledVersions;

/** Non-static wrapper around Composer\InstalledVersions so it can be mocked. */
class InstalledVersionsAdapter
{
    public function isInstalled(string $packageName): bool
    {
        return InstalledVersions::isInstalled($packageName);
    }

    public function getPrettyVersion(string $packageName): ?string
    {
        if (!InstalledVersions::isInstalled($packageName)) {
            return null;
        }

        return InstalledVersions::getPrettyVersion($packageName);
    }
}
