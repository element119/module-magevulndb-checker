<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Service;

use Element119\MageVulnDbChecker\Exception\FeedFetchException;
use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Advisory\IdGenerator;
use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use Element119\MageVulnDbChecker\Model\Feed\YamlModuleParser;
use Element119\MageVulnDbChecker\Model\Http\Downloader;
use Element119\MageVulnDbChecker\Model\Http\Response;
use Element119\MageVulnDbChecker\Service\PendingPrCollector;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Framework\FlagManager;
use Magento\Framework\Stdlib\DateTime\DateTime;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class PendingPrCollectorTest extends TestCase
{
    private const API = 'https://api.github.com/repos/sansecio/magevulndb';
    private const ID_A = '11111111-1111-4111-8111-111111111111';
    private const ID_B = '22222222-2222-4222-8222-222222222222';

    private ModuleConfig&MockObject $config;
    private FlagManager&MockObject $flagManager;
    private DateTime&MockObject $dateTime;
    private Downloader&MockObject $downloader;
    private LoggerInterface&MockObject $logger;

    /** @var array<string,Response|\Throwable> */
    private array $routes = [];
    /** @var array<int,array{url:string,headers:array,timeout:int}> */
    private array $calls = [];
    private int $now = 1000;
    private int $advancePerRequest = 0;
    private mixed $storedFlag = null;

    protected function setUp(): void
    {
        $this->config = $this->createMock(ModuleConfig::class);
        $this->config->method('isPendingPrFeedEnabled')->willReturn(true);
        $this->config->method('getGithubApiUrl')->willReturn(self::API);
        $this->config->method('getGithubToken')->willReturn('');

        $this->flagManager = $this->createMock(FlagManager::class);
        $this->flagManager->method('getFlagData')->willReturnCallback(fn () => $this->storedFlag);

        $this->dateTime = $this->createMock(DateTime::class);
        $this->dateTime->method('gmtTimestamp')->willReturnCallback(fn () => $this->now);

        $this->logger = $this->createMock(LoggerInterface::class);

        $this->downloader = $this->createMock(Downloader::class);
        $this->downloader->method('get')->willReturnCallback(
            function (string $url, array $headers = [], int $timeout = 30) {
                $this->calls[] = ['url' => $url, 'headers' => $headers, 'timeout' => $timeout];
                $this->now += $this->advancePerRequest;
                $route = $this->routes[$url] ?? new Response(404, '');

                if ($route instanceof \Throwable) {
                    throw $route;
                }

                return $route;
            }
        );
    }

    public function testCollectReturnsEmptyWithoutHttpCallsWhenFeatureDisabled(): void
    {
        $config = $this->createMock(ModuleConfig::class);
        $config->method('isPendingPrFeedEnabled')->willReturn(false);
        $downloader = $this->createMock(Downloader::class);
        $downloader->expects($this->never())->method('get');

        $snapshot = $this->createCollector($config, $downloader)->collect([]);

        $this->assertSame([], $snapshot->advisories);
        $this->assertFalse($snapshot->fresh);
    }

    public function testCollectParsesYamlFilesFromOpenPullRequestsAndTagsPrNumberAndUrl(): void
    {
        $this->routePulls([259 => 'https://github.com/x/pull/259']);
        $this->routeFiles(259, [['m2/Mageplaza_Smtp.yaml', 'added']]);
        $this->routeRaw(259, 'm2/Mageplaza_Smtp.yaml', $this->yaml('Mageplaza_Smtp', [self::ID_A => 'Smtp bug']));

        $snapshot = $this->createCollector()->collect([]);

        $this->assertTrue($snapshot->fresh);
        $this->assertCount(1, $snapshot->advisories);
        $advisory = $snapshot->advisories[0];
        $this->assertSame(self::ID_A, $advisory->advisoryId);
        $this->assertSame('pending_pr', $advisory->source);
        $this->assertSame(259, $advisory->prNumber);
        $this->assertSame('https://github.com/x/pull/259', $advisory->prUrl);
        $this->assertSame(1000, $snapshot->fetchedAt);
    }

    public function testCollectIgnoresNonM2AndRemovedFiles(): void
    {
        $this->routePulls([1 => 'u1']);
        $this->routeFiles(1, [
            ['README.md', 'modified'],
            ['m2/Gone_Module.yaml', 'removed'],
            ['m2/sub/Nested.yaml', 'added'],
            ['m2/Good_Module.yaml', 'modified'],
        ]);
        $this->routeRaw(1, 'm2/Good_Module.yaml', $this->yaml('Good_Module', [self::ID_A => 'Good']));

        $snapshot = $this->createCollector()->collect([]);

        $this->assertCount(1, $snapshot->advisories);
        $rawCalls = array_filter($this->calls, fn ($c) => str_contains($c['url'], '/raw/'));
        $this->assertCount(1, $rawCalls);
    }

    public function testCollectDropsAdvisoriesAlreadyPresentOnMain(): void
    {
        $this->routePulls([253 => 'u']);
        $this->routeFiles(253, [['m2/Mageplaza_Blog.yaml', 'modified']]);
        $this->routeRaw(253, 'm2/Mageplaza_Blog.yaml', $this->yaml('Mageplaza_Blog', [
            self::ID_A => 'Old', self::ID_B => 'New',
        ]));

        $snapshot = $this->createCollector()->collect([self::ID_A]);

        $this->assertCount(1, $snapshot->advisories);
        $this->assertSame(self::ID_B, $snapshot->advisories[0]->advisoryId);
    }

    public function testCollectKeepsLowestPrNumberForDuplicateAdvisory(): void
    {
        $this->routePulls([300 => 'u300', 200 => 'u200']);

        foreach ([300, 200] as $number) {
            $this->routeFiles($number, [['m2/Dup.yaml', 'added']]);
            $this->routeRaw($number, 'm2/Dup.yaml', $this->yaml('Dup', [self::ID_A => 'Dup']));
        }

        $snapshot = $this->createCollector()->collect([]);

        $this->assertCount(1, $snapshot->advisories);
        $this->assertSame(200, $snapshot->advisories[0]->prNumber);
        $this->assertSame('u200', $snapshot->advisories[0]->prUrl);
    }

    public function testCollectSendsAuthorizationHeaderOnlyToApiWhenTokenConfigured(): void
    {
        $config = $this->createMock(ModuleConfig::class);
        $config->method('isPendingPrFeedEnabled')->willReturn(true);
        $config->method('getGithubApiUrl')->willReturn(self::API);
        $config->method('getGithubToken')->willReturn('secret');
        $this->routePulls([1 => 'u1']);
        $this->routeFiles(1, [['m2/A_B.yaml', 'added']]);
        $this->routeRaw(1, 'm2/A_B.yaml', $this->yaml('A_B', [self::ID_A => 'T']));

        $this->createCollector($config)->collect([]);

        $this->assertCount(3, $this->calls);

        foreach ($this->calls as $call) {
            if (str_starts_with($call['url'], self::API)) {
                $this->assertSame('Bearer secret', $call['headers']['Authorization']);
                $this->assertSame('application/vnd.github+json', $call['headers']['Accept']);
                $this->assertSame('2022-11-28', $call['headers']['X-GitHub-Api-Version']);
            } else {
                $this->assertArrayNotHasKey('Authorization', $call['headers']);
            }
        }
    }

    public function testCollectWithholdsTokenWhenApiUrlIsNotGithub(): void
    {
        $api = 'https://evil.example/repos/sansecio/magevulndb';
        $config = $this->createMock(ModuleConfig::class);
        $config->method('isPendingPrFeedEnabled')->willReturn(true);
        $config->method('getGithubApiUrl')->willReturn($api);
        $config->method('getGithubToken')->willReturn('secret');
        $this->routes[$api . '/pulls?state=open&per_page=100&page=1'] = new Response(200, '[]');
        $this->logger->expects($this->once())->method('warning')
            ->with($this->stringContains('GitHub token not sent'));

        $this->createCollector($config)->collect([]);

        $this->assertCount(1, $this->calls);
        $this->assertArrayNotHasKey('Authorization', $this->calls[0]['headers']);
    }

    public function testCollectReturnsPreviousSnapshotFilteredAgainstMainOnRateLimit(): void
    {
        $previousA = (new Advisory('M_A', self::ID_A, 'a', '2026-01-01', '<1'))->withPendingPr(5, 'u5');
        $previousB = (new Advisory('M_B', self::ID_B, 'b', '2026-01-01', '<1'))->withPendingPr(6, 'u6');
        $this->storedFlag = [
            'advisories' => [$previousA->toArray(), $previousB->toArray()],
            'fetchedAt' => 500,
        ];
        $this->routes[self::API . '/pulls?state=open&per_page=100&page=1'] = new Response(403, '{}');

        $snapshot = $this->createCollector()->collect([self::ID_A]);

        $this->assertFalse($snapshot->fresh);
        $this->assertSame(500, $snapshot->fetchedAt);
        $this->assertCount(1, $snapshot->advisories);
        $this->assertSame(self::ID_B, $snapshot->advisories[0]->advisoryId);
    }

    public function testCollectFollowsPaginationUntilShortPage(): void
    {
        $page1 = [];

        for ($i = 1; $i <= 100; $i++) {
            $page1[] = ['number' => $i, 'html_url' => 'u' . $i];
            $this->routeFiles($i, []);
        }

        $this->routes[self::API . '/pulls?state=open&per_page=100&page=1'] = new Response(200, json_encode($page1));
        $this->routes[self::API . '/pulls?state=open&per_page=100&page=2'] = new Response(
            200,
            json_encode([['number' => 101, 'html_url' => 'u101']])
        );
        $this->routeFiles(101, []);

        $this->createCollector()->collect([]);

        $urls = array_column($this->calls, 'url');
        $this->assertContains(self::API . '/pulls?state=open&per_page=100&page=2', $urls);
        $this->assertNotContains(self::API . '/pulls?state=open&per_page=100&page=3', $urls);
        $this->assertContains(self::API . '/pulls/101/files?per_page=100', $urls);
    }

    public function testCollectPassesTenSecondTimeoutToEveryRequest(): void
    {
        $this->routePulls([1 => 'u1']);
        $this->routeFiles(1, [['m2/A_B.yaml', 'added']]);
        $this->routeRaw(1, 'm2/A_B.yaml', $this->yaml('A_B', [self::ID_A => 'T']));

        $this->createCollector()->collect([]);

        $this->assertNotEmpty($this->calls);

        foreach ($this->calls as $call) {
            $this->assertSame(10, $call['timeout']);
        }
    }

    public function testCollectStopsAndKeepsPreviousSnapshotWhenTimeBudgetExceeded(): void
    {
        $previous = (new Advisory('M_A', self::ID_A, 'a', '2026-01-01', '<1'))->withPendingPr(5, 'u5');
        $this->storedFlag = ['advisories' => [$previous->toArray()], 'fetchedAt' => 500];
        $this->routePulls([1 => 'u1', 2 => 'u2']);
        $this->routeFiles(1, []);
        $this->routeFiles(2, []);
        $this->advancePerRequest = 61;
        $this->flagManager->expects($this->never())->method('saveFlag');

        $snapshot = $this->createCollector()->collect([]);

        $this->assertCount(1, $this->calls);
        $this->assertFalse($snapshot->fresh);
        $this->assertSame(self::ID_A, $snapshot->advisories[0]->advisoryId);
    }

    public function testCollectSavesFlagOnSuccess(): void
    {
        $this->routePulls([]);
        $this->flagManager->expects($this->once())->method('saveFlag')
            ->with('element119_magevulndb_pending', ['advisories' => [], 'fetchedAt' => 1000]);

        $this->createCollector()->collect([]);
    }

    public function testCollectSkipsMalformedYamlAndFailedFiles(): void
    {
        $this->routePulls([1 => 'u1']);
        $this->routeFiles(1, [['m2/Bad_One.yaml', 'added'], ['m2/Err_One.yaml', 'added']]);
        $this->routeRaw(1, 'm2/Bad_One.yaml', "module: [unclosed\n");
        $this->routes[$this->rawUrl(1, 'm2/Err_One.yaml')] = new FeedFetchException('boom');

        $snapshot = $this->createCollector()->collect([]);

        $this->assertTrue($snapshot->fresh);
        $this->assertSame([], $snapshot->advisories);
    }

    private function createCollector(?ModuleConfig $config = null, ?Downloader $downloader = null): PendingPrCollector
    {
        return new PendingPrCollector(
            new YamlModuleParser(new IdGenerator(), new SeverityResolver()),
            $downloader ?? $this->downloader,
            $config ?? $this->config,
            $this->flagManager,
            $this->dateTime,
            $this->logger
        );
    }

    private function yaml(string $module, array $advisories): string
    {
        $out = "module: $module\nadvisories:\n";

        foreach ($advisories as $id => $title) {
            $out .= "  - id: $id\n    title: $title\n    affected: '<1.0'\n    published: 2026-01-01\n";
        }

        return $out;
    }

    private function rawUrl(int $pr, string $file): string
    {
        return "https://github.com/sansecio/magevulndb/raw/sha$pr/$file";
    }

    private function routePulls(array $prs): void
    {
        $items = [];

        foreach ($prs as $number => $url) {
            $items[] = ['number' => $number, 'html_url' => $url];
        }

        $this->routes[self::API . '/pulls?state=open&per_page=100&page=1'] = new Response(200, json_encode($items));
    }

    private function routeFiles(int $pr, array $files): void
    {
        $items = array_map(fn ($f) => [
            'filename' => $f[0],
            'status' => $f[1],
            'raw_url' => $this->rawUrl($pr, $f[0]),
        ], $files);

        $this->routes[self::API . "/pulls/$pr/files?per_page=100"] = new Response(200, json_encode($items));
    }

    private function routeRaw(int $pr, string $file, string $body): void
    {
        $this->routes[$this->rawUrl($pr, $file)] = new Response(200, $body);
    }
}
