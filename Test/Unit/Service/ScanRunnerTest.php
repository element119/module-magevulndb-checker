<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Service;

use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Feed\FeedSnapshot;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledModule;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledModuleProvider;
use Element119\MageVulnDbChecker\Model\Matcher\Finding;
use Element119\MageVulnDbChecker\Model\Matcher\VulnerabilityMatcher;
use Element119\MageVulnDbChecker\Model\PendingSnapshot;
use Element119\MageVulnDbChecker\Service\EmailNotifier;
use Element119\MageVulnDbChecker\Service\FeedUpdater;
use Element119\MageVulnDbChecker\Service\FindingSynchronizer;
use Element119\MageVulnDbChecker\Service\PendingPrCollector;
use Element119\MageVulnDbChecker\Service\ScanRunner;
use Element119\MageVulnDbChecker\Service\SyncResult;
use Magento\Framework\FlagManager;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\Stdlib\DateTime\DateTime;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class ScanRunnerTest extends TestCase
{
    private const NOW = '2026-12-23 10:00:00';

    private InstalledModuleProvider|MockObject $moduleProvider;
    private VulnerabilityMatcher|MockObject $matcher;
    private EmailNotifier|MockObject $notifier;
    private FeedUpdater|MockObject $feedUpdater;
    private FindingSynchronizer|MockObject $synchronizer;
    private PendingPrCollector|MockObject $pendingCollector;
    private FlagManager|MockObject $flagManager;
    private LockManagerInterface|MockObject $lockManager;
    private LoggerInterface|MockObject $logger;
    private ScanRunner $runner;

    protected function setUp(): void
    {
        $this->moduleProvider = $this->createMock(InstalledModuleProvider::class);
        $this->matcher = $this->createMock(VulnerabilityMatcher::class);
        $this->notifier = $this->createMock(EmailNotifier::class);
        $this->feedUpdater = $this->createMock(FeedUpdater::class);
        $this->synchronizer = $this->createMock(FindingSynchronizer::class);
        $this->pendingCollector = $this->createMock(PendingPrCollector::class);
        $this->flagManager = $this->createMock(FlagManager::class);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $this->lockManager->method('lock')->willReturn(true);
        $this->logger = $this->createMock(LoggerInterface::class);
        $dateTime = $this->createMock(DateTime::class);
        $dateTime->method('gmtDate')->willReturn(self::NOW);

        $this->runner = new ScanRunner(
            $this->moduleProvider,
            $this->matcher,
            $this->notifier,
            $this->feedUpdater,
            $this->synchronizer,
            $this->pendingCollector,
            $this->flagManager,
            $this->lockManager,
            $dateTime,
            $this->logger
        );
    }

    public function testRunSyncsMatchedFindingsFromFeedAndPendingAdvisories(): void
    {
        $main = $this->advisory('Vendor_A', 'a-1', ['vendor/a']);
        $pending = $this->advisory('Vendor_B', 'b-1', ['vendor/b'], 'pending_pr');
        $modules = ['Vendor_A' => new InstalledModule('Vendor_A', true, 'vendor/a', '1.0.0')];
        $finding = new Finding($modules['Vendor_A'], $main, Finding::MATCH_VERSION);
        $syncResult = new SyncResult(1, [$finding], [$finding]);

        $this->feedUpdater->method('update')->willReturn(
            new FeedSnapshot(FeedSnapshot::SOURCE_YAML, 'now', [$main], true)
        );
        $this->pendingCollector->method('collect')->willReturn(new PendingSnapshot([$pending], 1, true));
        $this->moduleProvider->expects($this->once())->method('getModules')
            ->with(['Vendor_A' => ['vendor/a'], 'Vendor_B' => ['vendor/b']])
            ->willReturn($modules);
        $this->matcher->expects($this->once())->method('match')->with($modules, [$main, $pending])
            ->willReturn([$finding]);
        $this->synchronizer->expects($this->once())->method('sync')->with([$finding])->willReturn($syncResult);
        $this->notifier->expects($this->once())->method('notify')->with($syncResult);

        $result = $this->runner->run();

        $this->assertTrue($result->success);
        $this->assertSame('yaml', $result->feedSource);
        $this->assertTrue($result->feedFresh);
        $this->assertSame(1, $result->advisoryCount);
        $this->assertSame(1, $result->pendingCount);
        $this->assertSame(1, $result->findingCount);
        $this->assertSame(1, $result->newFindingCount);
    }

    public function testRunPassesMainAdvisoryIdsToPendingCollector(): void
    {
        $this->feedUpdater->method('update')->willReturn(new FeedSnapshot(
            FeedSnapshot::SOURCE_YAML,
            'now',
            [$this->advisory('Vendor_A', 'a-1'), $this->advisory('Vendor_A', 'a-2')],
            true
        ));
        $this->pendingCollector->expects($this->once())->method('collect')->with(['a-1', 'a-2'])
            ->willReturn(new PendingSnapshot([], 0, false));
        $this->matcher->method('match')->willReturn([]);
        $this->synchronizer->method('sync')->willReturn(new SyncResult(0, [], []));

        $this->runner->run();
    }

    public function testRunSkipsPendingCollectorWhenFeedSourceIsCsv(): void
    {
        $this->feedUpdater->method('update')->willReturn(
            new FeedSnapshot(FeedSnapshot::SOURCE_CSV, 'now', [$this->advisory('Vendor_A', 'a-1')], true)
        );
        $this->pendingCollector->expects($this->never())->method('collect');
        $this->matcher->method('match')->willReturn([]);
        $this->synchronizer->method('sync')->willReturn(new SyncResult(0, [], []));

        $result = $this->runner->run();

        $this->assertTrue($result->success);
        $this->assertSame(0, $result->pendingCount);
        $this->assertStringContainsString('Pending PR feed skipped while using CSV fallback data.', $result->message);
    }

    public function testRunDoesNotSyncWhenNoFeedAvailable(): void
    {
        $this->feedUpdater->method('update')->willReturn(null);
        $this->synchronizer->expects($this->never())->method('sync');
        $this->notifier->expects($this->never())->method('notify');
        $this->flagManager->expects($this->once())->method('saveFlag');

        $result = $this->runner->run();

        $this->assertFalse($result->success);
        $this->assertNull($result->feedSource);
        $this->assertSame('No advisory data available', $result->message);
    }

    public function testRunSavesLastScanSummary(): void
    {
        $this->feedUpdater->method('update')->willReturn(
            new FeedSnapshot(FeedSnapshot::SOURCE_YAML, 'now', [$this->advisory('Vendor_A', 'a-1')], false)
        );
        $this->pendingCollector->method('collect')->willReturn(new PendingSnapshot([], 0, false));
        $this->matcher->method('match')->willReturn([]);
        $this->synchronizer->method('sync')->willReturn(new SyncResult(0, [], []));
        $saved = null;
        $this->flagManager->expects($this->once())->method('saveFlag')
            ->willReturnCallback(function (string $code, $value) use (&$saved) {
                $saved = [$code, $value];

                return true;
            });

        $this->runner->run();

        $this->assertSame('element119_magevulndb_last_scan', $saved[0]);
        $this->assertSame(ScanRunner::FLAG_CODE, $saved[0]);
        $this->assertSame(
            [
                'success' => true,
                'feedSource' => 'yaml',
                'feedFresh' => false,
                'advisoryCount' => 1,
                'pendingCount' => 0,
                'findingCount' => 0,
                'newFindingCount' => 0,
                'message' => $saved[1]['message'],
                'ran_at' => self::NOW,
            ],
            $saved[1]
        );
    }

    public function testRunSwallowsNotifierExceptions(): void
    {
        $this->feedUpdater->method('update')->willReturn(
            new FeedSnapshot(FeedSnapshot::SOURCE_YAML, 'now', [], true)
        );
        $this->pendingCollector->method('collect')->willReturn(new PendingSnapshot([], 0, true));
        $this->matcher->method('match')->willReturn([]);
        $this->synchronizer->method('sync')->willReturn(new SyncResult(0, [], []));
        $this->notifier->method('notify')->willThrowException(new \RuntimeException('smtp down'));
        $this->logger->expects($this->once())->method('error');

        $result = $this->runner->run();

        $this->assertTrue($result->success);
    }

    public function testRunReturnsFailureWithoutScanningWhenLockNotAcquired(): void
    {
        $lockManager = $this->createMock(LockManagerInterface::class);
        $lockManager->expects($this->once())->method('lock')->with('element119_magevulndb_scan', 0)
            ->willReturn(false);
        $lockManager->expects($this->never())->method('unlock');
        $dateTime = $this->createMock(DateTime::class);
        $runner = new ScanRunner(
            $this->moduleProvider,
            $this->matcher,
            $this->notifier,
            $this->feedUpdater,
            $this->synchronizer,
            $this->pendingCollector,
            $this->flagManager,
            $lockManager,
            $dateTime,
            $this->logger
        );
        $this->feedUpdater->expects($this->never())->method('update');
        $this->synchronizer->expects($this->never())->method('sync');
        $this->flagManager->expects($this->never())->method('saveFlag');

        $result = $runner->run();

        $this->assertFalse($result->success);
        $this->assertSame('A scan is already running.', $result->message);
    }

    public function testRunReportsFailureAndSkipsNotifyWhenSyncThrows(): void
    {
        $this->feedUpdater->method('update')->willReturn(
            new FeedSnapshot(FeedSnapshot::SOURCE_YAML, 'now', [], true)
        );
        $this->pendingCollector->method('collect')->willReturn(new PendingSnapshot([], 0, true));
        $this->matcher->method('match')->willReturn([]);
        $this->synchronizer->method('sync')->willThrowException(new \RuntimeException('secret db detail'));
        $this->notifier->expects($this->never())->method('notify');
        $this->flagManager->expects($this->once())->method('saveFlag');
        $this->logger->expects($this->once())->method('error');
        $this->lockManager->expects($this->once())->method('unlock')->with('element119_magevulndb_scan');

        $result = $this->runner->run();

        $this->assertFalse($result->success);
        $this->assertSame('Scan failed: see system log', $result->message);
        $this->assertStringNotContainsString('secret', $result->message);
    }

    private function advisory(
        string $module,
        string $id,
        array $packages = [],
        string $source = 'yaml'
    ): Advisory {
        return new Advisory($module, $id, 'Title', '2026-01-01', '<1.0', 'high', composerPackages: $packages,
            source: $source);
    }
}
