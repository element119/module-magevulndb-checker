<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Service;

use Element119\MageVulnDbChecker\Exception\FeedFetchException;
use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Feed\CsvParser;
use Element119\MageVulnDbChecker\Model\Feed\TarballReader;
use Element119\MageVulnDbChecker\Model\Feed\YamlModuleParser;
use Element119\MageVulnDbChecker\Model\Http\Downloader;
use Element119\MageVulnDbChecker\Model\Http\Response;
use Element119\MageVulnDbChecker\Service\FeedUpdater;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Framework\FlagManager;
use Magento\Framework\Stdlib\DateTime\DateTime;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class FeedUpdaterTest extends TestCase
{
    private CsvParser|MockObject $csvParser;
    private Downloader|MockObject $downloader;
    private FlagManager|MockObject $flagManager;
    private ModuleConfig|MockObject $config;
    private TarballReader|MockObject $tarballReader;
    private YamlModuleParser|MockObject $yamlParser;
    private FeedUpdater $updater;

    protected function setUp(): void
    {
        $this->csvParser = $this->createMock(CsvParser::class);
        $this->downloader = $this->createMock(Downloader::class);
        $this->flagManager = $this->createMock(FlagManager::class);
        $this->config = $this->createMock(ModuleConfig::class);
        $this->tarballReader = $this->createMock(TarballReader::class);
        $this->yamlParser = $this->createMock(YamlModuleParser::class);
        $dateTime = $this->createMock(DateTime::class);
        $dateTime->method('gmtDate')->willReturn('2026-12-23 10:00:00');
        $this->config->method('getArchiveUrl')->willReturn('https://example.com/a.tar.gz');
        $this->config->method('getCsvUrl')->willReturn('https://example.com/a.csv');

        $this->updater = new FeedUpdater(
            $this->csvParser,
            $dateTime,
            $this->downloader,
            $this->flagManager,
            $this->createMock(LoggerInterface::class),
            $this->config,
            $this->tarballReader,
            $this->yamlParser
        );
    }

    private function advisory(string $id, string $source = 'yaml'): Advisory
    {
        return new Advisory('Vendor_Mod', $id, 'T', '2026-01-01', '<1.0', source: $source);
    }

    private function stored(string $source): array
    {
        return [
            'source' => $source,
            'fetched_at' => '2026-12-01 00:00:00',
            'advisories' => [$this->advisory('old', $source)->toArray()],
        ];
    }

    private function yamlWillReturn(array $files, array $parsed): void
    {
        $this->downloader->method('get')->willReturn(new Response(200, 'gz'));
        $this->tarballReader->method('extractYaml')->willReturn($files);
        $this->yamlParser->method('parse')->willReturnOnConsecutiveCalls(...$parsed);
    }

    public function testFeedUpdaterSavesAndReturnsFreshYamlSnapshot(): void
    {
        $this->yamlWillReturn(['a.yaml' => 'x'], [[$this->advisory('one')]]);
        $this->flagManager->expects($this->once())->method('saveFlag')->with(
            'element119_magevulndb_feed',
            $this->callback(fn ($p) => $p['source'] === 'yaml'
                && $p['fetched_at'] === '2026-12-23 10:00:00'
                && count($p['advisories']) === 1)
        );

        $snapshot = $this->updater->update();

        $this->assertSame('yaml', $snapshot->source);
        $this->assertTrue($snapshot->fresh);
        $this->assertSame('2026-12-23 10:00:00', $snapshot->fetchedAt);
        $this->assertCount(1, $snapshot->advisories);
    }

    public function testFeedUpdaterSkipsSingleMalformedYamlFileAndKeepsOthers(): void
    {
        $this->downloader->method('get')->willReturn(new Response(200, 'gz'));
        $this->tarballReader->method('extractYaml')->willReturn(['a.yaml' => 'x', 'b.yaml' => 'y']);
        $this->yamlParser->method('parse')->willReturnCallback(
            fn (string $yaml) => $yaml === 'x' ? throw new FeedParseException('bad') : [$this->advisory('two')]
        );

        $snapshot = $this->updater->update();

        $this->assertTrue($snapshot->fresh);
        $this->assertCount(1, $snapshot->advisories);
    }

    public function testFeedUpdaterTreatsNon200OrZeroAdvisoriesAsFailure(): void
    {
        $this->downloader->method('get')->willReturnOnConsecutiveCalls(
            new Response(500, ''),
            new Response(200, 'gz')
        );
        $this->tarballReader->method('extractYaml')->willReturn(['a.yaml' => 'x']);
        $this->yamlParser->method('parse')->willReturn([]);
        $this->flagManager->method('getFlagData')->willReturn(null);
        $this->config->method('isCsvFallbackEnabled')->willReturn(false);
        $this->flagManager->expects($this->never())->method('saveFlag');

        $this->assertNull($this->updater->update());
        $this->assertNull($this->updater->update());
    }

    public function testFeedUpdaterPrefersCachedYamlSnapshotOverCsvFallback(): void
    {
        $this->downloader->expects($this->once())->method('get')->willThrowException(new FeedFetchException('x'));
        $this->flagManager->method('getFlagData')->willReturn($this->stored('yaml'));
        $this->config->method('isCsvFallbackEnabled')->willReturn(true);

        $snapshot = $this->updater->update();

        $this->assertSame('yaml', $snapshot->source);
        $this->assertFalse($snapshot->fresh);
        $this->assertSame('old', $snapshot->advisories[0]->advisoryId);
    }

    public function testFeedUpdaterUsesCsvWhenYamlFailsWithoutCachedYamlAndFallbackEnabled(): void
    {
        $this->downloader->method('get')->willReturnCallback(
            fn (string $url) => str_ends_with($url, '.csv')
                ? new Response(200, 'csv')
                : throw new FeedFetchException('x')
        );
        $this->flagManager->method('getFlagData')->willReturn($this->stored('csv'));
        $this->config->method('isCsvFallbackEnabled')->willReturn(true);
        $this->csvParser->method('parse')->willReturn([$this->advisory('c1', 'csv')]);
        $this->flagManager->expects($this->once())->method('saveFlag')->with(
            'element119_magevulndb_feed',
            $this->callback(fn ($p) => $p['source'] === 'csv')
        );

        $snapshot = $this->updater->update();

        $this->assertSame('csv', $snapshot->source);
        $this->assertTrue($snapshot->fresh);
        $this->assertSame('c1', $snapshot->advisories[0]->advisoryId);
    }

    public function testFeedUpdaterReturnsLastGoodSnapshotWhenFetchFailsAndFallbackDisabled(): void
    {
        $this->downloader->method('get')->willThrowException(new FeedFetchException('x'));
        $this->flagManager->method('getFlagData')->willReturn($this->stored('csv'));
        $this->config->method('isCsvFallbackEnabled')->willReturn(false);

        $snapshot = $this->updater->update();

        $this->assertSame('csv', $snapshot->source);
        $this->assertFalse($snapshot->fresh);
    }

    public function testFeedUpdaterReturnsNullWhenFetchFailsAndNoSnapshotExists(): void
    {
        $this->downloader->method('get')->willThrowException(new FeedFetchException('x'));
        $this->flagManager->method('getFlagData')->willReturn(null);
        $this->config->method('isCsvFallbackEnabled')->willReturn(true);

        $this->assertNull($this->updater->update());
    }
}
