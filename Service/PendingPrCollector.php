<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

use Element119\MageVulnDbChecker\Exception\FeedFetchException;
use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Exception\PendingFeedException;
use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Feed\YamlModuleParser;
use Element119\MageVulnDbChecker\Model\Http\Downloader;
use Element119\MageVulnDbChecker\Model\PendingSnapshot;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Framework\FlagManager;
use Magento\Framework\Stdlib\DateTime\DateTime;
use Psr\Log\LoggerInterface;

class PendingPrCollector
{
    public const FLAG_CODE = 'element119_magevulndb_pending';
    public const PER_REQUEST_TIMEOUT = 10;
    public const TIME_BUDGET_SECONDS = 60;

    private const PAGE_SIZE = 100;
    private const MAX_PAGES = 3;
    private const FILE_PATTERN = '#^m2/[A-Za-z0-9_]+\.yaml$#';
    private const TOKEN_HOST = 'api.github.com';

    private int $startedAt = 0;

    public function __construct(
        private readonly YamlModuleParser $yamlModuleParser,
        private readonly Downloader $downloader,
        private readonly ModuleConfig $moduleConfig,
        private readonly FlagManager $flagManager,
        private readonly DateTime $dateTime,
        private readonly LoggerInterface $logger
    ) {}

    /**
     * @param string[] $mainAdvisoryIds
     */
    public function collect(array $mainAdvisoryIds): PendingSnapshot
    {
        if (!$this->moduleConfig->isPendingPrFeedEnabled()) {
            return new PendingSnapshot([], 0, false);
        }

        $this->startedAt = $this->dateTime->gmtTimestamp();

        try {
            $advisories = $this->collectAdvisories(array_flip($mainAdvisoryIds));
        } catch (FeedFetchException | PendingFeedException $e) {
            $this->logger->warning('Pending PR feed not refreshed, keeping previous snapshot: ' . $e->getMessage());

            return $this->previousSnapshot(array_flip($mainAdvisoryIds));
        }

        $fetchedAt = $this->dateTime->gmtTimestamp();
        $this->flagManager->saveFlag(self::FLAG_CODE, [
            'advisories' => array_map(static fn (Advisory $advisory) => $advisory->toArray(), $advisories),
            'fetchedAt' => $fetchedAt,
        ]);

        return new PendingSnapshot($advisories, $fetchedAt, true);
    }

    /**
     * @param array<string,int> $mainIds
     * @return Advisory[]
     * @throws FeedFetchException
     * @throws PendingFeedException
     */
    private function collectAdvisories(array $mainIds): array
    {
        $byId = [];

        foreach ($this->fetchOpenPullRequests() as $pr) {
            foreach ($this->fetchPullRequestAdvisories($pr['number'], $pr['url']) as $advisory) {
                $id = $advisory->advisoryId;

                if (isset($mainIds[$id]) || (isset($byId[$id]) && $byId[$id]->prNumber <= $pr['number'])) {
                    continue;
                }

                $byId[$id] = $advisory;
            }
        }

        return array_values($byId);
    }

    /**
     * @return array<int,array{number:int,url:string}>
     * @throws FeedFetchException
     * @throws PendingFeedException
     */
    private function fetchOpenPullRequests(): array
    {
        $api = rtrim($this->moduleConfig->getGithubApiUrl(), '/');
        $pullRequests = [];

        for ($page = 1; $page <= self::MAX_PAGES; $page++) {
            $items = $this->fetchApiJson($api . '/pulls?state=open&per_page=' . self::PAGE_SIZE . '&page=' . $page);

            foreach ($items as $item) {
                $pullRequests[] = ['number' => (int)($item['number'] ?? 0), 'url' => (string)($item['html_url'] ?? '')];
            }

            if (count($items) < self::PAGE_SIZE) {
                break;
            }
        }

        return $pullRequests;
    }

    /**
     * @return Advisory[]
     * @throws FeedFetchException
     * @throws PendingFeedException
     */
    private function fetchPullRequestAdvisories(int $number, string $url): array
    {
        $api = rtrim($this->moduleConfig->getGithubApiUrl(), '/');
        $files = $this->fetchApiJson($api . '/pulls/' . $number . '/files?per_page=' . self::PAGE_SIZE);
        $advisories = [];

        foreach ($files as $file) {
            $name = (string)($file['filename'] ?? '');

            if (preg_match(self::FILE_PATTERN, $name) !== 1 || ($file['status'] ?? '') === 'removed') {
                continue;
            }

            foreach ($this->fetchFileAdvisories($number, $name, (string)($file['raw_url'] ?? '')) as $advisory) {
                $advisories[] = $advisory->withPendingPr($number, $url);
            }
        }

        return $advisories;
    }

    /**
     * A failing single file is logged and skipped; only a spent time budget aborts.
     *
     * @return Advisory[]
     * @throws PendingFeedException
     */
    private function fetchFileAdvisories(int $number, string $name, string $rawUrl): array
    {
        $this->assertWithinBudget();

        try {
            $response = $this->downloader->get($rawUrl, [], self::PER_REQUEST_TIMEOUT);

            if ($response->status !== 200) {
                $this->logger->warning(sprintf('PR #%d: %s returned HTTP %d, skipped.', $number, $name, $response->status));

                return [];
            }

            return $this->yamlModuleParser->parse($response->body, 'pending_pr');
        } catch (FeedFetchException | FeedParseException $e) {
            $this->logger->warning(sprintf('PR #%d: %s skipped: %s', $number, $name, $e->getMessage()));

            return [];
        }
    }

    /**
     * @return array<int,array>
     * @throws FeedFetchException
     * @throws PendingFeedException
     */
    private function fetchApiJson(string $url): array
    {
        $this->assertWithinBudget();

        $headers = ['Accept' => 'application/vnd.github+json', 'X-GitHub-Api-Version' => '2022-11-28'];
        $token = $this->moduleConfig->getGithubToken();

        if ($token !== '' && $this->isTokenHost($url)) {
            $headers['Authorization'] = 'Bearer ' . $token;
        } elseif ($token !== '') {
            $this->logger->warning('GitHub token not sent: API URL host is not ' . self::TOKEN_HOST . '.');
        }

        $response = $this->downloader->get($url, $headers, self::PER_REQUEST_TIMEOUT);

        if (in_array($response->status, [403, 429], true)) {
            throw new PendingFeedException('GitHub rate limit or access denied (HTTP ' . $response->status . ').');
        }

        $data = $response->status === 200 ? json_decode($response->body, true) : null;

        if (!is_array($data)) {
            throw new PendingFeedException('Unexpected GitHub response (HTTP ' . $response->status . ') for ' . $url);
        }

        return $data;
    }

    /**
     * The token must only ever reach GitHub's API, whatever the configured API URL says.
     */
    private function isTokenHost(string $url): bool
    {
        $parts = parse_url($url);

        return ($parts['scheme'] ?? '') === 'https' && strtolower($parts['host'] ?? '') === self::TOKEN_HOST;
    }

    /**
     * @throws PendingFeedException
     */
    private function assertWithinBudget(): void
    {
        if ($this->dateTime->gmtTimestamp() - $this->startedAt >= self::TIME_BUDGET_SECONDS) {
            throw new PendingFeedException('Time budget of ' . self::TIME_BUDGET_SECONDS . 's exceeded.');
        }
    }

    /**
     * @param array<string,int> $mainIds
     */
    private function previousSnapshot(array $mainIds): PendingSnapshot
    {
        $data = $this->flagManager->getFlagData(self::FLAG_CODE);
        $advisories = [];

        foreach ((is_array($data) ? ($data['advisories'] ?? []) : []) as $row) {
            $advisory = Advisory::fromArray((array)$row);

            if (!isset($mainIds[$advisory->advisoryId])) {
                $advisories[] = $advisory;
            }
        }

        return new PendingSnapshot($advisories, is_array($data) ? (int)($data['fetchedAt'] ?? 0) : 0, false);
    }
}
