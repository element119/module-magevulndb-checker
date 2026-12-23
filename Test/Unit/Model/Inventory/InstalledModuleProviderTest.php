<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Inventory;

use Element119\MageVulnDbChecker\Model\Inventory\InstalledModule;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledModuleProvider;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledVersionsAdapter;
use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;
use Magento\Framework\Module\PackageInfo;
use Magento\Framework\Module\PackageInfoFactory;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

class InstalledModuleProviderTest extends TestCase
{
    private InstalledVersionsAdapter&MockObject $adapter;
    private FullModuleList&MockObject $fullModuleList;
    private ModuleListInterface&MockObject $moduleList;
    private PackageInfo&MockObject $packageInfo;
    private PackageInfoFactory&MockObject $packageInfoFactory;
    private InstalledModuleProvider $provider;

    protected function setUp(): void
    {
        $this->adapter = $this->createMock(InstalledVersionsAdapter::class);
        $this->fullModuleList = $this->createMock(FullModuleList::class);
        $this->moduleList = $this->createMock(ModuleListInterface::class);
        $this->packageInfo = $this->createMock(PackageInfo::class);
        $this->packageInfoFactory = $this->createMock(PackageInfoFactory::class);
        $this->packageInfoFactory->method('create')->willReturn($this->packageInfo);

        $this->provider = new InstalledModuleProvider(
            $this->adapter,
            $this->fullModuleList,
            $this->moduleList,
            $this->packageInfoFactory
        );
    }

    /**
     * @param array<string, string> $packages module => package name
     * @param string[] $enabled
     * @param array<string, string> $versions package => pretty version (installed packages)
     */
    private function arrange(array $packages, array $enabled, array $versions): void
    {
        $this->fullModuleList->method('getNames')->willReturn(array_keys($packages));
        $this->moduleList->method('has')->willReturnCallback(
            static fn(string $name): bool => in_array($name, $enabled, true)
        );
        $this->packageInfo->method('getPackageName')->willReturnCallback(
            static fn(string $name): string => $packages[$name]
        );
        $this->adapter->method('isInstalled')->willReturnCallback(
            static fn(string $pkg): bool => isset($versions[$pkg])
        );
        $this->adapter->method('getPrettyVersion')->willReturnCallback(
            static fn(string $pkg): ?string => $versions[$pkg] ?? null
        );
    }

    public function testProviderResolvesPackageAndVersionForComposerModule(): void
    {
        $this->arrange(['Hyva_Admin' => 'hyva-themes/magento2-hyva-admin'], ['Hyva_Admin'], [
            'hyva-themes/magento2-hyva-admin' => 'v1.1.27',
        ]);

        $modules = $this->provider->getModules();

        $this->assertEquals(
            ['Hyva_Admin' => new InstalledModule('Hyva_Admin', true, 'hyva-themes/magento2-hyva-admin', '1.1.27')],
            $modules
        );
    }

    public function testProviderLeavesVersionNullForNonComposerModule(): void
    {
        $this->arrange(['WhiteStores_Foo' => ''], ['WhiteStores_Foo'], []);

        $module = $this->provider->getModules()['WhiteStores_Foo'];

        $this->assertNull($module->packageName);
        $this->assertNull($module->version);
    }

    public function testProviderUsesAdvisoryComposerPackagesWhenPackageInfoHasNone(): void
    {
        $this->arrange(['Acme_Thing' => ''], ['Acme_Thing'], ['acme/other' => '2.0.0']);

        $module = $this->provider->getModules(['Acme_Thing' => ['acme/missing', 'acme/other']])['Acme_Thing'];

        $this->assertSame('acme/other', $module->packageName);
        $this->assertSame('2.0.0', $module->version);
    }

    public function testProviderMarksDisabledModulesAsNotEnabled(): void
    {
        $this->arrange(['Acme_Off' => 'acme/off'], [], ['acme/off' => '1.0.0']);

        $module = $this->provider->getModules()['Acme_Off'];

        $this->assertFalse($module->enabled);
        $this->assertSame('acme/off', $module->packageName);
        $this->assertSame('1.0.0', $module->version);
    }
}
