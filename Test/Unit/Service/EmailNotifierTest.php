<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Service;

use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledModule;
use Element119\MageVulnDbChecker\Model\Matcher\Finding;
use Element119\MageVulnDbChecker\Service\EmailNotifier;
use Element119\MageVulnDbChecker\Service\SyncResult;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Mail\TransportInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

class EmailNotifierTest extends TestCase
{
    private ModuleConfig|MockObject $config;
    private TransportBuilder|MockObject $transportBuilder;
    private UrlInterface|MockObject $url;
    private EmailNotifier $notifier;

    protected function setUp(): void
    {
        $this->config = $this->createMock(ModuleConfig::class);
        $this->transportBuilder = $this->createMock(TransportBuilder::class);
        $this->url = $this->createMock(UrlInterface::class);
        $this->notifier = new EmailNotifier($this->config, $this->transportBuilder, $this->url);
    }

    public function testNotifierSendsOnlyWhenNewFindingsInNewOnlyMode(): void
    {
        $this->configure('new_only');
        $finding = $this->finding('Vendor_A', 'a', 'high');
        $other = $this->finding('Vendor_B', 'b', 'low');
        $vars = $this->expectSend();

        $this->assertTrue($this->notifier->notify(new SyncResult(2, [$finding, $other], [$finding])));
        $this->assertSame(1, $vars()['new_count']);
        $this->assertSame(2, $vars()['total_count']);
        $this->assertCount(1, $vars()['findings']);
        $this->assertSame('Vendor_A', $vars()['findings'][0]['module']);
    }

    public function testNotifierDoesNotSendInNewOnlyModeWithoutNewFindings(): void
    {
        $this->configure('new_only');
        $this->transportBuilder->expects($this->never())->method('getTransport');

        $finding = $this->finding('Vendor_A', 'a', 'high');

        $this->assertFalse($this->notifier->notify(new SyncResult(1, [$finding], [])));
    }

    public function testNotifierSendsAllFindingsSortedBySeverityInEveryScanMode(): void
    {
        $this->configure('every_scan');
        $findings = [
            $this->finding('Vendor_Z', 'z', 'low'),
            $this->finding('Vendor_B', 'b', 'critical'),
            $this->finding('Vendor_A', 'a', 'critical'),
            $this->finding('Vendor_M', 'm', 'unscored'),
        ];
        $vars = $this->expectSend();

        $this->assertTrue($this->notifier->notify(new SyncResult(4, $findings, [])));
        $this->assertSame(
            ['Vendor_A', 'Vendor_B', 'Vendor_Z', 'Vendor_M'],
            array_column($vars()['findings'], 'module')
        );
        $this->assertSame('https://admin/grid', $vars()['grid_url']);
    }

    public function testNotifierSendsSeparateMessagePerRecipient(): void
    {
        $this->configure('every_scan', ['a@example.com', 'b@example.com']);
        $finding = $this->finding('Vendor_A', 'a', 'high');
        $this->expectSend(['a@example.com', 'b@example.com']);

        $this->assertTrue($this->notifier->notify(new SyncResult(1, [$finding], [$finding])));
    }

    public function testNotifierSkipsWhenDisabledOrNoRecipients(): void
    {
        $finding = $this->finding('Vendor_A', 'a', 'high');
        $result = new SyncResult(1, [$finding], [$finding]);
        $this->transportBuilder->expects($this->never())->method('getTransport');

        $this->config->method('isEmailEnabled')->willReturnOnConsecutiveCalls(false, true);
        $this->config->method('getEmailRecipients')->willReturn([]);
        $this->config->method('getEmailFrequency')->willReturn('every_scan');

        $this->assertFalse($this->notifier->notify($result));
        $this->assertFalse($this->notifier->notify($result));
    }

    /**
     * @param string[] $recipients
     */
    private function configure(string $frequency, array $recipients = ['a@example.com']): void
    {
        $this->config->method('isEmailEnabled')->willReturn(true);
        $this->config->method('getEmailRecipients')->willReturn($recipients);
        $this->config->method('getEmailFrequency')->willReturn($frequency);
        $this->url->method('getUrl')->with('magevulndb_checker/findings/index', ['_nosecret' => true])
            ->willReturn('https://admin/grid');
    }

    /**
     * @param string[] $recipients
     * @return callable returns the captured template vars
     */
    private function expectSend(array $recipients = ['a@example.com']): callable
    {
        $captured = [];
        $sentTo = [];
        $transports = 0;
        $transport = $this->createMock(TransportInterface::class);
        $transport->expects($this->exactly(count($recipients)))->method('sendMessage');
        $this->transportBuilder->method('setTemplateIdentifier')->with('magevulndb_checker_findings')
            ->willReturnSelf();
        $this->transportBuilder->method('setTemplateOptions')->willReturnSelf();
        $this->transportBuilder->method('setTemplateVars')->willReturnCallback(
            function (array $vars) use (&$captured) {
                $captured = $vars;

                return $this->transportBuilder;
            }
        );
        $this->transportBuilder->method('setFromByScope')->with('general')->willReturnSelf();
        $this->transportBuilder->expects($this->exactly(count($recipients)))->method('addTo')->willReturnCallback(
            function ($address) use (&$sentTo) {
                $sentTo[] = $address;

                return $this->transportBuilder;
            }
        );
        $this->transportBuilder->method('getTransport')->willReturnCallback(
            function () use ($transport, &$sentTo, &$transports, $recipients) {
                // Each transport must carry exactly one recipient, in order
                $transports++;
                $this->assertSame(array_slice($recipients, 0, $transports), $sentTo);

                return $transport;
            }
        );

        return function () use (&$captured) {
            return $captured;
        };
    }

    private function finding(string $module, string $id, string $severity): Finding
    {
        return new Finding(
            new InstalledModule($module, true, 'vendor/pkg', '1.0.0'),
            new Advisory($module, $id, 'Title', '2026-01-01', '<2.0', $severity),
            Finding::MATCH_VERSION
        );
    }
}
