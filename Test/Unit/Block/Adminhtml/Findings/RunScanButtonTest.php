<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Block\Adminhtml\Findings;

use Element119\MageVulnDbChecker\Block\Adminhtml\Findings\RunScanButton;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Escaper;
use Magento\Framework\UrlInterface;
use PHPUnit\Framework\TestCase;

class RunScanButtonTest extends TestCase
{
    public function testRunScanButtonHiddenWithoutRunPermission(): void
    {
        $this->assertSame([], $this->createButton(false)->getButtonData());
    }

    public function testRunScanButtonPostsToRunControllerWithConfirmation(): void
    {
        $data = $this->createButton(true)->getButtonData();

        $this->assertSame('Run Scan Now', (string)$data['label']);
        $this->assertStringContainsString("deleteConfirm('", $data['on_click']);
        $this->assertStringContainsString("'https://admin.test/run', {\"data\": {}})", $data['on_click']);
    }

    private function createButton(bool $allowed): RunScanButton
    {
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->with('Element119_MageVulnDbChecker::run')->willReturn($allowed);
        $url = $this->createMock(UrlInterface::class);
        $url->method('getUrl')->with('magevulndb_checker/scan/run')->willReturn('https://admin.test/run');

        return new RunScanButton($authorization, $this->createEscaper(), $url);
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
