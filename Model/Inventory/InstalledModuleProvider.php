<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Inventory;

use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;
use Magento\Framework\Module\PackageInfo;
use Magento\Framework\Module\PackageInfoFactory;

class InstalledModuleProvider
{
    private ?PackageInfo $packageInfo = null;

    public function __construct(
        private readonly InstalledVersionsAdapter $installedVersions,
        private readonly FullModuleList $fullModuleList,
        private readonly ModuleListInterface $moduleList,
        private readonly PackageInfoFactory $packageInfoFactory
    ) {}

    /**
     * @param array<string, string[]> $fallbackPackages module name => composer packages from advisories
     * @return array<string, InstalledModule> keyed by module name
     */
    public function getModules(array $fallbackPackages = []): array
    {
        $modules = [];

        foreach ($this->fullModuleList->getNames() as $name) {
            $package = $this->resolvePackage($name, $fallbackPackages[$name] ?? []);
            $modules[$name] = new InstalledModule(
                $name,
                $this->moduleList->has($name),
                $package,
                $package === null ? null : $this->resolveVersion($package)
            );
        }

        return $modules;
    }

    /**
     * @param string[] $fallbacks
     */
    private function resolvePackage(string $moduleName, array $fallbacks): ?string
    {
        $package = $this->getPackageInfo()->getPackageName($moduleName);

        if ($package !== '' && $this->installedVersions->isInstalled($package)) {
            return $package;
        }

        foreach ($fallbacks as $fallback) {
            if ($this->installedVersions->isInstalled($fallback)) {
                return $fallback;
            }
        }

        return null;
    }

    private function resolveVersion(string $package): ?string
    {
        $version = $this->installedVersions->getPrettyVersion($package);

        return $version === null ? null : ltrim($version, 'v');
    }

    private function getPackageInfo(): PackageInfo
    {
        return $this->packageInfo ??= $this->packageInfoFactory->create();
    }
}
