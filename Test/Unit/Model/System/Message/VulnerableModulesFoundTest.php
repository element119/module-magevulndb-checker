<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\System\Message;

use Element119\MageVulnDbChecker\Model\System\Message\VulnerableModulesFound;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\Escaper;
use Magento\Framework\Notification\MessageInterface;
use PHPUnit\Framework\TestCase;

class VulnerableModulesFoundTest extends TestCase
{
    /**
     * @dataProvider hiddenProvider
     */
    public function testNoticeHiddenWhenDisabledOrNoFindings(bool $enabled, int $count): void
    {
        $this->assertFalse($this->createMessage($enabled, ['count' => $count, 'exploited' => 0])->isDisplayed());
    }

    public static function hiddenProvider(): array
    {
        return [
            'disabled with findings' => [false, 5],
            'enabled without findings' => [true, 0],
        ];
    }

    public function testNoticeIsShownWhenEnabledWithFindings(): void
    {
        $message = $this->createMessage(true, ['count' => 2, 'exploited' => 0]);

        $this->assertTrue($message->isDisplayed());
        $this->assertSame(MessageInterface::SEVERITY_MAJOR, $message->getSeverity());
        $this->assertSame('element119_magevulndb_vulnerable_modules', $message->getIdentity());
        $this->assertStringContainsString('found 2 installed module(s)', (string)$message->getText());
        $this->assertStringContainsString('href="https://admin.test/findings"', (string)$message->getText());
        $this->assertStringNotContainsString('actively exploited', (string)$message->getText());
    }

    public function testNoticeIsCriticalWhenKnownExploitedFindingExists(): void
    {
        $message = $this->createMessage(true, ['count' => 3, 'exploited' => 1]);

        $this->assertSame(MessageInterface::SEVERITY_CRITICAL, $message->getSeverity());
        $this->assertStringContainsString('actively exploited', (string)$message->getText());
    }

    public function testNoticeQueriesDatabaseOncePerRequest(): void
    {
        $message = $this->createMessage(true, ['count' => 3, 'exploited' => 1], 1);

        $message->isDisplayed();
        $message->getSeverity();
        $message->getText();
    }

    private function createMessage(bool $enabled, array $row, int $expectedFetches = null): VulnerableModulesFound
    {
        $config = $this->createMock(ModuleConfig::class);
        $config->method('isAdminNoticeEnabled')->willReturn($enabled);

        $connection = $this->createMock(AdapterInterface::class);
        $connection->expects($expectedFetches === null ? $this->any() : $this->exactly($expectedFetches))
            ->method('fetchRow')
            ->willReturn($row);
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnArgument(0);

        $url = $this->createMock(UrlInterface::class);
        $url->method('getUrl')->with('magevulndb_checker/findings/index')->willReturn('https://admin.test/findings');

        return new VulnerableModulesFound($config, $this->createEscaper(), $resource, $url);
    }

    private function createEscaper(): Escaper
    {
        $escaper = $this->createMock(Escaper::class);
        $escape = static fn ($value): string => htmlspecialchars((string)$value, ENT_QUOTES);
        $escaper->method('escapeUrl')->willReturnCallback($escape);
        $escaper->method('escapeHtml')->willReturnCallback($escape);
        $escaper->method('escapeJs')->willReturnArgument(0);

        return $escaper;
    }
}
