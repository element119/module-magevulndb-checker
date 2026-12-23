<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

use Element119\MageVulnDbChecker\Exception\FeedFetchException;
use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Feed\CsvParser;
use Element119\MageVulnDbChecker\Model\Feed\FeedSnapshot;
use Element119\MageVulnDbChecker\Model\Feed\TarballReader;
use Element119\MageVulnDbChecker\Model\Feed\YamlModuleParser;
use Element119\MageVulnDbChecker\Model\Http\Downloader;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Framework\FlagManager;
use Magento\Framework\Stdlib\DateTime\DateTime;
use Psr\Log\LoggerInterface;

class FeedUpdater
{
    public const FLAG_CODE = 'element119_magevulndb_feed';

    public function __construct(
        private readonly CsvParser $csvParser,
        private readonly DateTime $dateTime,
        private readonly Downloader $downloader,
        private readonly FlagManager $flagManager,
        private readonly LoggerInterface $logger,
        private readonly ModuleConfig $moduleConfig,
        private readonly TarballReader $tarballReader,
        private readonly YamlModuleParser $yamlModuleParser
    ) {}

    /**
     * Fallback order: fresh YAML, cached YAML, CSV (flag on, no cached YAML), any cached snapshot, null.
     */
    public function update(): ?FeedSnapshot
    {
        try {
            return $this->save(FeedSnapshot::SOURCE_YAML, $this->fetchYaml());
        } catch (FeedFetchException | FeedParseException $e) {
            $this->logger->warning('MageVulnDb YAML feed update failed: ' . $e->getMessage());
        }

        $cached = $this->loadCached();

        if ($cached !== null && $cached->source === FeedSnapshot::SOURCE_YAML) {
            return $cached;
        }

        if ($this->moduleConfig->isCsvFallbackEnabled()) {
            try {
                return $this->save(FeedSnapshot::SOURCE_CSV, $this->fetchCsv());
            } catch (FeedFetchException | FeedParseException $e) {
                $this->logger->warning('MageVulnDb CSV feed update failed: ' . $e->getMessage());
            }
        }

        return $cached;
    }

    /**
     * @return Advisory[]
     * @throws FeedFetchException
     * @throws FeedParseException
     */
    private function fetchYaml(): array
    {
        $response = $this->downloader->get($this->moduleConfig->getArchiveUrl());

        if ($response->status !== 200) {
            throw new FeedFetchException('Archive download returned HTTP ' . $response->status);
        }

        $advisories = [];

        foreach ($this->tarballReader->extractYaml($response->body) as $path => $yaml) {
            try {
                array_push($advisories, ...$this->yamlModuleParser->parse($yaml));
            } catch (FeedParseException $e) {
                $this->logger->warning('Skipping malformed advisory file ' . $path . ': ' . $e->getMessage());
            }
        }

        if ($advisories === []) {
            throw new FeedParseException('Archive contained no advisories.');
        }

        return $advisories;
    }

    /**
     * @return Advisory[]
     * @throws FeedFetchException
     * @throws FeedParseException
     */
    private function fetchCsv(): array
    {
        $response = $this->downloader->get($this->moduleConfig->getCsvUrl());

        if ($response->status !== 200) {
            throw new FeedFetchException('CSV download returned HTTP ' . $response->status);
        }

        $advisories = $this->csvParser->parse($response->body);

        if ($advisories === []) {
            throw new FeedParseException('CSV contained no advisories.');
        }

        return $advisories;
    }

    /**
     * @param Advisory[] $advisories
     */
    private function save(string $source, array $advisories): FeedSnapshot
    {
        $fetchedAt = $this->dateTime->gmtDate();
        $this->flagManager->saveFlag(self::FLAG_CODE, [
            'source' => $source,
            'fetched_at' => $fetchedAt,
            'advisories' => array_map(static fn (Advisory $advisory) => $advisory->toArray(), $advisories),
        ]);

        return new FeedSnapshot($source, $fetchedAt, $advisories, true);
    }

    private function loadCached(): ?FeedSnapshot
    {
        $data = $this->flagManager->getFlagData(self::FLAG_CODE);

        if (!is_array($data)) {
            return null;
        }

        try {
            return new FeedSnapshot(
                (string)$data['source'],
                (string)$data['fetched_at'],
                array_map(static fn (array $row) => Advisory::fromArray($row), $data['advisories']),
                false
            );
        } catch (\Throwable $e) {
            $this->logger->warning('Stored MageVulnDb feed snapshot is unreadable: ' . $e->getMessage());

            return null;
        }
    }
}
