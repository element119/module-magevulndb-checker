<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Feed\FeedSnapshot;
use Element119\MageVulnDbChecker\Model\Inventory\InstalledModuleProvider;
use Element119\MageVulnDbChecker\Model\Matcher\VulnerabilityMatcher;
use Magento\Framework\FlagManager;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\Stdlib\DateTime\DateTime;
use Psr\Log\LoggerInterface;

class ScanRunner
{
    public const FLAG_CODE = 'element119_magevulndb_last_scan';
    public const LOCK_NAME = 'element119_magevulndb_scan';

    private const CSV_SKIPPED_MESSAGE = 'Pending PR feed skipped while using CSV fallback data.';

    public function __construct(
        private readonly InstalledModuleProvider $installedModuleProvider,
        private readonly VulnerabilityMatcher $vulnerabilityMatcher,
        private readonly EmailNotifier $emailNotifier,
        private readonly FeedUpdater $feedUpdater,
        private readonly FindingSynchronizer $findingSynchronizer,
        private readonly PendingPrCollector $pendingPrCollector,
        private readonly FlagManager $flagManager,
        private readonly LockManagerInterface $lockManager,
        private readonly DateTime $dateTime,
        private readonly LoggerInterface $logger
    ) {}

    public function run(): ScanResult
    {
        if (!$this->lockManager->lock(self::LOCK_NAME, 0)) {
            return new ScanResult(false, null, false, 0, 0, 0, 0, 'A scan is already running.');
        }

        try {
            $result = $this->scan();
            $this->saveSummary($result);

            return $result;
        } finally {
            $this->lockManager->unlock(self::LOCK_NAME);
        }
    }

    private function scan(): ScanResult
    {
        $feed = null;
        $pendingCount = 0;

        try {
            $feed = $this->feedUpdater->update();

            if ($feed === null) {
                return new ScanResult(false, null, false, 0, 0, 0, 0, 'No advisory data available');
            }

            $isYaml = $feed->source === FeedSnapshot::SOURCE_YAML;
            $pending = $isYaml
                ? $this->pendingPrCollector->collect(array_map(
                    static fn (Advisory $advisory): string => $advisory->advisoryId,
                    $feed->advisories
                ))->advisories
                : [];
            $pendingCount = count($pending);
            $advisories = array_merge($feed->advisories, $pending);
            $modules = $this->installedModuleProvider->getModules($this->buildFallbackPackages($advisories));
            $syncResult = $this->findingSynchronizer->sync(
                $this->vulnerabilityMatcher->match($modules, $advisories)
            );
        } catch (\Throwable $exception) {
            $this->logger->error('MageVulnDB scan failed: ' . $exception->getMessage(), ['exception' => $exception]);

            return new ScanResult(
                false,
                $feed?->source,
                $feed?->fresh ?? false,
                count($feed->advisories ?? []),
                $pendingCount,
                0,
                0,
                'Scan failed: see system log'
            );
        }

        $this->notify($syncResult);

        return new ScanResult(
            true,
            $feed->source,
            $feed->fresh,
            count($feed->advisories),
            $pendingCount,
            $syncResult->total,
            count($syncResult->newFindings),
            $isYaml ? 'Scan completed.' : 'Scan completed. ' . self::CSV_SKIPPED_MESSAGE
        );
    }

    private function notify(SyncResult $syncResult): void
    {
        try {
            $this->emailNotifier->notify($syncResult);
        } catch (\Throwable $exception) {
            $this->logger->error('MageVulnDB email notification failed: ' . $exception->getMessage());
        }
    }

    /**
     * @param Advisory[] $advisories
     * @return array<string, string[]>
     */
    private function buildFallbackPackages(array $advisories): array
    {
        $map = [];

        foreach ($advisories as $advisory) {
            if ($advisory->composerPackages !== []) {
                $map[$advisory->moduleName] = array_values(array_unique(array_merge(
                    $map[$advisory->moduleName] ?? [],
                    $advisory->composerPackages
                )));
            }
        }

        return $map;
    }

    private function saveSummary(ScanResult $result): void
    {
        $this->flagManager->saveFlag(
            self::FLAG_CODE,
            $result->toArray() + ['ran_at' => $this->dateTime->gmtDate()]
        );
    }
}
