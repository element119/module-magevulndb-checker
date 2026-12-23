<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use Element119\MageVulnDbChecker\Model\Matcher\Finding;
use Element119\MageVulnDbChecker\Model\ResourceModel\FindingRecord;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Stdlib\DateTime\DateTime;

class FindingSynchronizer
{
    private const PENDING_SOURCE = 'pending_pr';

    public function __construct(
        private readonly ResourceConnection $resourceConnection,
        private readonly DateTime $dateTime
    ) {}

    /**
     * Replace the stored snapshot with the given findings in one transaction.
     *
     * @param Finding[] $findings
     * @throws \Throwable
     */
    public function sync(array $findings): SyncResult
    {
        $findings = $this->deduplicate($findings);
        $connection = $this->resourceConnection->getConnection();
        $table = $this->resourceConnection->getTableName(FindingRecord::MAIN_TABLE);
        $now = $this->dateTime->gmtDate();

        $connection->beginTransaction();

        try {
            $previous = $this->loadPreviousFirstDetected($table);
            $connection->delete($table);

            $rows = [];
            $newFindings = [];

            foreach ($findings as $key => $finding) {
                if (!isset($previous[$key])) {
                    $newFindings[] = $finding;
                }

                $rows[] = $this->toRow($finding, $previous[$key] ?? $now, $now);
            }

            if ($rows !== []) {
                $connection->insertMultiple($table, $rows);
            }

            $connection->commit();
        } catch (\Throwable $exception) {
            $connection->rollBack();

            throw $exception;
        }

        $findings = array_values($findings);

        return new SyncResult(count($findings), $findings, $newFindings);
    }

    /**
     * @return array<string, string> First detected timestamp keyed by "module|advisoryId"
     */
    private function loadPreviousFirstDetected(string $table): array
    {
        $connection = $this->resourceConnection->getConnection();
        $select = $connection->select()->from($table, ['module_name', 'advisory_id', 'first_detected_at']);
        $previous = [];

        foreach ($connection->fetchAll($select) as $row) {
            $previous[$this->key($row['module_name'], $row['advisory_id'])] = $row['first_detected_at'];
        }

        return $previous;
    }

    /**
     * @param Finding[] $findings
     * @return array<string, Finding> Keyed by "module|advisoryId"
     */
    private function deduplicate(array $findings): array
    {
        $unique = [];

        foreach ($findings as $finding) {
            $key = $this->key($finding->advisory->moduleName, $finding->advisory->advisoryId);

            if (!isset($unique[$key])
                || ($unique[$key]->advisory->source === self::PENDING_SOURCE
                    && $finding->advisory->source !== self::PENDING_SOURCE)
            ) {
                $unique[$key] = $finding;
            }
        }

        return $unique;
    }

    private function key(string $moduleName, string $advisoryId): string
    {
        return $moduleName . '|' . $advisoryId;
    }

    private function toRow(Finding $finding, string $firstDetectedAt, string $lastDetectedAt): array
    {
        $advisory = $finding->advisory;

        return [
            'module_name' => $advisory->moduleName,
            'package_name' => $finding->module->packageName,
            'installed_version' => $finding->module->version,
            'module_enabled' => (int)$finding->module->enabled,
            'match_type' => $finding->matchType,
            'advisory_id' => $advisory->advisoryId,
            'title' => $advisory->title,
            'severity' => $advisory->severity,
            'severity_rank' => SeverityResolver::RANK[$advisory->severity] ?? 0,
            'cvss' => $advisory->cvss ?: null,
            'affected' => $advisory->affected,
            'access' => $advisory->access ?: null,
            'known_exploited' => (int)$advisory->knownExploited,
            'abandoned' => (int)$advisory->abandoned,
            'reference' => $advisory->reference ?: null,
            'update_url' => $advisory->updateUrl ?: null,
            'cve' => $advisory->cve ?: null,
            'ghsa' => $advisory->ghsa ?: null,
            'source' => $advisory->source,
            'pr_number' => $advisory->prNumber,
            'pr_url' => $advisory->prUrl,
            'first_detected_at' => $firstDetectedAt,
            'last_detected_at' => $lastDetectedAt,
        ];
    }
}
