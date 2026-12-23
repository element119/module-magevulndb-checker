<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\System\Message;

use Element119\MageVulnDbChecker\Model\ResourceModel\FindingRecord;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Escaper;
use Magento\Framework\Notification\MessageInterface;
use Magento\Framework\Phrase;

class VulnerableModulesFound implements MessageInterface
{
    private ?array $summary = null;

    public function __construct(
        private readonly ModuleConfig $moduleConfig,
        private readonly Escaper $escaper,
        private readonly ResourceConnection $resourceConnection,
        private readonly UrlInterface $urlBuilder
    ) {}

    public function getIdentity(): string
    {
        return 'element119_magevulndb_vulnerable_modules';
    }

    public function isDisplayed(): bool
    {
        return $this->moduleConfig->isAdminNoticeEnabled() && $this->getSummary()['count'] > 0;
    }

    public function getSeverity(): int
    {
        return $this->getSummary()['exploited'] > 0
            ? MessageInterface::SEVERITY_CRITICAL
            : MessageInterface::SEVERITY_MAJOR;
    }

    public function getText(): Phrase
    {
        $summary = $this->getSummary();
        $text = 'MageVulnDB Checker found %1 installed module(s) with known vulnerabilities.';

        if ($summary['exploited'] > 0) {
            $text .= ' At least one is known to be actively exploited.';
        }

        return __(
            $text . ' <a href="%2">View findings.</a>',
            $summary['count'],
            $this->escaper->escapeUrl($this->urlBuilder->getUrl('magevulndb_checker/findings/index'))
        );
    }

    /**
     * @return array{count: int, exploited: int}
     */
    private function getSummary(): array
    {
        if ($this->summary === null) {
            $connection = $this->resourceConnection->getConnection();
            $table = $this->resourceConnection->getTableName(FindingRecord::MAIN_TABLE);
            $row = $connection->fetchRow(
                "SELECT COUNT(*) AS count, MAX(known_exploited) AS exploited FROM {$table}"
            );
            $this->summary = [
                'count' => (int)($row['count'] ?? 0),
                'exploited' => (int)($row['exploited'] ?? 0),
            ];
        }

        return $this->summary;
    }
}
