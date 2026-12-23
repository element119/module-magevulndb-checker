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
use Element119\MageVulnDbChecker\Service\FindingSynchronizer;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use Magento\Framework\Stdlib\DateTime\DateTime;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

class FindingSynchronizerTest extends TestCase
{
    private const TABLE = 'pfx_element119_magevulndb_finding';
    private const NOW = '2026-12-23 10:00:00';

    private AdapterInterface|MockObject $connection;
    private FindingSynchronizer $synchronizer;
    private array $previousRows = [];

    protected function setUp(): void
    {
        $select = $this->createMock(Select::class);
        $select->method('from')->willReturnSelf();

        $this->connection = $this->createMock(AdapterInterface::class);
        $this->connection->method('select')->willReturn($select);
        $this->connection->method('fetchAll')->willReturnCallback(fn() => $this->previousRows);

        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($this->connection);
        $resource->method('getTableName')->with('element119_magevulndb_finding')->willReturn(self::TABLE);

        $dateTime = $this->createMock(DateTime::class);
        $dateTime->method('gmtDate')->willReturn(self::NOW);

        $this->synchronizer = new FindingSynchronizer($resource, $dateTime);
    }

    public function testSyncInsertsAllFindingsWhenTableEmptyAndMarksThemNew(): void
    {
        $a = $this->finding('Vendor_A', 'id-a', 'high');
        $b = $this->finding('Vendor_B', 'id-b', 'critical', 'pending_pr');
        $inserted = null;

        $this->connection->expects($this->once())->method('beginTransaction');
        $this->connection->expects($this->once())->method('delete')->with(self::TABLE);
        $this->connection->expects($this->once())->method('insertMultiple')
            ->willReturnCallback(function (string $table, array $rows) use (&$inserted) {
                $this->assertSame(self::TABLE, $table);
                $inserted = $rows;

                return count($rows);
            });
        $this->connection->expects($this->once())->method('commit');

        $result = $this->synchronizer->sync([$a, $b]);

        $this->assertSame(2, $result->total);
        $this->assertSame([$a, $b], $result->findings);
        $this->assertSame([$a, $b], $result->newFindings);
        $this->assertSame(self::NOW, $inserted[0]['first_detected_at']);
        $this->assertSame(self::NOW, $inserted[0]['last_detected_at']);
        $this->assertSame(3, $inserted[0]['severity_rank']);
        $this->assertSame(4, $inserted[1]['severity_rank']);
        $this->assertSame(1, $inserted[0]['module_enabled']);
        $this->assertSame(0, $inserted[0]['known_exploited']);
        $this->assertSame('Vendor_A', $inserted[0]['module_name']);
        $this->assertSame('pending_pr', $inserted[1]['source']);
    }

    public function testSyncPreservesFirstDetectedAtForPreviouslySeenFindings(): void
    {
        $this->previousRows = [
            ['module_name' => 'Vendor_A', 'advisory_id' => 'id-a', 'first_detected_at' => '2026-01-01 00:00:00'],
        ];
        $inserted = null;
        $this->captureInserts($inserted);

        $this->synchronizer->sync([$this->finding('Vendor_A', 'id-a'), $this->finding('Vendor_B', 'id-b')]);

        $this->assertSame('2026-01-01 00:00:00', $inserted[0]['first_detected_at']);
        $this->assertSame(self::NOW, $inserted[0]['last_detected_at']);
        $this->assertSame(self::NOW, $inserted[1]['first_detected_at']);
    }

    public function testSyncReportsOnlyUnseenFindingsAsNew(): void
    {
        $this->previousRows = [
            ['module_name' => 'Vendor_A', 'advisory_id' => 'id-a', 'first_detected_at' => '2026-01-01 00:00:00'],
        ];
        $seen = $this->finding('Vendor_A', 'id-a');
        $unseen = $this->finding('Vendor_A', 'id-b');

        $result = $this->synchronizer->sync([$seen, $unseen]);

        $this->assertSame([$unseen], $result->newFindings);
        $this->assertSame([$seen, $unseen], $result->findings);
    }

    public function testSyncWithEmptyFindingsClearsTable(): void
    {
        $this->connection->expects($this->once())->method('delete')->with(self::TABLE);
        $this->connection->expects($this->never())->method('insertMultiple');
        $this->connection->expects($this->once())->method('commit');

        $result = $this->synchronizer->sync([]);

        $this->assertSame(0, $result->total);
        $this->assertSame([], $result->findings);
        $this->assertSame([], $result->newFindings);
    }

    public function testSyncRollsBackAndRethrowsOnInsertFailure(): void
    {
        $this->connection->method('insertMultiple')->willThrowException(new \RuntimeException('boom'));
        $this->connection->expects($this->once())->method('rollBack');
        $this->connection->expects($this->never())->method('commit');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('boom');

        $this->synchronizer->sync([$this->finding('Vendor_A', 'id-a')]);
    }

    public function testSyncDeduplicatesSameModuleAdvisoryPreferringNonPendingSource(): void
    {
        $pending = $this->finding('Vendor_A', 'id-a', 'high', 'pending_pr');
        $yaml = $this->finding('Vendor_A', 'id-a', 'high', 'yaml');
        $other = $this->finding('Vendor_B', 'id-b');
        $inserted = null;
        $this->captureInserts($inserted);

        $result = $this->synchronizer->sync([$pending, $yaml, $other]);

        $this->assertSame(2, $result->total);
        $this->assertSame([$yaml, $other], $result->findings);
        $this->assertSame([$yaml, $other], $result->newFindings);
        $this->assertCount(2, $inserted);
        $this->assertSame('yaml', $inserted[0]['source']);
    }

    public function testSyncKeepsFirstWhenDuplicatesShareSourceType(): void
    {
        $first = $this->finding('Vendor_A', 'id-a', 'high', 'yaml');
        $second = $this->finding('Vendor_A', 'id-a', 'low', 'csv');

        $result = $this->synchronizer->sync([$first, $second]);

        $this->assertSame([$first], $result->findings);
    }

    private function captureInserts(?array &$inserted): void
    {
        $this->connection->method('insertMultiple')
            ->willReturnCallback(function (string $table, array $rows) use (&$inserted) {
                $inserted = $rows;

                return count($rows);
            });
    }

    private function finding(
        string $module,
        string $advisoryId,
        string $severity = 'high',
        string $source = 'yaml'
    ): Finding {
        return new Finding(
            new InstalledModule($module, true, 'vendor/package', '1.0.0'),
            new Advisory($module, $advisoryId, 'Title', '2026-01-01', '<2.0', $severity, source: $source),
            Finding::MATCH_VERSION
        );
    }
}
