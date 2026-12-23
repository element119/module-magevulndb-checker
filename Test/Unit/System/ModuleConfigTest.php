<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\System;

use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Serialize\SerializerInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

class ModuleConfigTest extends TestCase
{
    private ScopeConfigInterface|MockObject $scopeConfig;
    private EncryptorInterface|MockObject $encryptor;
    private SerializerInterface|MockObject $serializer;
    private ModuleConfig $config;

    protected function setUp(): void
    {
        $this->scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $this->encryptor = $this->createMock(EncryptorInterface::class);
        $this->serializer = $this->createMock(SerializerInterface::class);
        $this->config = new ModuleConfig($this->encryptor, $this->scopeConfig, $this->serializer);
    }

    /**
     * @param array<string, mixed> $values
     */
    private function givenConfig(array $values): void
    {
        $this->scopeConfig->method('getValue')->willReturnCallback(
            static fn (string $path) => $values[$path] ?? null
        );
        $this->scopeConfig->method('isSetFlag')->willReturnCallback(
            static fn (string $path) => (bool)($values[$path] ?? false)
        );
    }

    public function testGetEmailRecipientsReturnsAddressesFromSerializedRows(): void
    {
        $this->givenConfig(['system/magevulndb_checker/email_recipients' => '{"json":1}']);
        $this->serializer->expects($this->once())->method('unserialize')->with('{"json":1}')->willReturn([
            'row_1' => ['email_address' => ' a@example.com '],
            'row_2' => ['email_address' => 'b@example.com'],
        ]);

        $this->assertSame(['a@example.com', 'b@example.com'], $this->config->getEmailRecipients());
    }

    /**
     * @dataProvider blankOrArrayRecipientsProvider
     */
    public function testGetEmailRecipientsHandlesAlreadyUnserializedArrayAndDropsBlankRows(
        mixed $raw,
        array $expected
    ): void {
        $this->givenConfig(['system/magevulndb_checker/email_recipients' => $raw]);
        $this->serializer->expects($this->never())->method('unserialize');

        $this->assertSame($expected, $this->config->getEmailRecipients());
    }

    public static function blankOrArrayRecipientsProvider(): array
    {
        return [
            'null' => [null, []],
            'empty string' => ['', []],
            'array with blank and malformed rows' => [
                [
                    ['email_address' => 'a@example.com'],
                    ['email_address' => '  '],
                    ['other' => 'x'],
                    ['email_address' => 'c@example.com'],
                ],
                ['a@example.com', 'c@example.com'],
            ],
        ];
    }

    public function testGetIgnoredModulesReturnsEmptyArrayWhenIgnoreListDisabled(): void
    {
        $this->givenConfig([
            'system/magevulndb_checker/ignore_list_enabled' => '0',
            'system/magevulndb_checker/ignored_modules' => [['module_name' => 'Vendor_Module']],
        ]);

        $this->assertSame([], $this->config->getIgnoredModules());
    }

    public function testGetIgnoredModulesReturnsTrimmedModuleNamesWhenEnabled(): void
    {
        $this->givenConfig([
            'system/magevulndb_checker/ignore_list_enabled' => '1',
            'system/magevulndb_checker/ignored_modules' => [
                ['module_name' => ' Vendor_Module '],
                ['module_name' => ''],
                ['module_name' => 'Other_Module'],
            ],
        ]);

        $this->assertSame(['Vendor_Module', 'Other_Module'], $this->config->getIgnoredModules());
    }

    public function testGetGithubTokenDecryptsStoredValue(): void
    {
        $this->givenConfig(['system/magevulndb_checker/github_token' => 'cipher']);
        $this->encryptor->expects($this->once())->method('decrypt')->with('cipher')->willReturn('plain');

        $this->assertSame('plain', $this->config->getGithubToken());
    }

    public function testGetGithubTokenReturnsEmptyStringWhenNotConfigured(): void
    {
        $this->givenConfig([]);
        $this->encryptor->expects($this->never())->method('decrypt');

        $this->assertSame('', $this->config->getGithubToken());
    }
}
