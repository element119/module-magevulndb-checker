<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Http;

use Element119\MageVulnDbChecker\Exception\FeedFetchException;
use Element119\MageVulnDbChecker\Model\Http\Downloader;
use Magento\Framework\HTTP\Client\Curl;
use Magento\Framework\HTTP\Client\CurlFactory;
use PHPUnit\Framework\TestCase;

class DownloaderTest extends TestCase
{
    public function testDownloaderFollowsHttpsRedirectAndReturnsFinalResponse(): void
    {
        $requested = [];
        $downloader = new Downloader($this->factory([
            $this->curl(302, ['Location' => '/other/path'], '', $requested),
            $this->curl(302, ['location' => 'https://raw.example.org/file'], '', $requested),
            $this->curl(200, ['Content-Type' => 'text/plain'], 'hello', $requested),
        ]));

        $response = $downloader->get('https://github.com/a/b', ['Authorization' => 'token x']);

        $this->assertSame(200, $response->status);
        $this->assertSame('hello', $response->body);
        $this->assertSame(['content-type' => 'text/plain'], $response->headers);
        $this->assertSame(
            ['https://github.com/a/b', 'https://github.com/other/path', 'https://raw.example.org/file'],
            $requested
        );
    }

    public function testDownloaderRejectsNonHttpsRedirectAndExcessiveHops(): void
    {
        $requested = [];
        $downloader = new Downloader($this->factory([
            $this->curl(301, ['location' => 'http://insecure.example.org/'], '', $requested),
        ]));

        try {
            $downloader->get('https://example.org/');
            $this->fail('Expected non-https redirect to be rejected');
        } catch (FeedFetchException) {
            $this->addToAssertionCount(1);
        }

        $loop = [];
        $downloader = new Downloader($this->factory([
            $this->curl(302, ['location' => '/1'], '', $loop),
            $this->curl(302, ['location' => '/2'], '', $loop),
            $this->curl(302, ['location' => '/3'], '', $loop),
            $this->curl(302, ['location' => '/4'], '', $loop),
        ]));

        try {
            $downloader->get('https://example.org/');
            $this->fail('Expected hop limit to be enforced');
        } catch (FeedFetchException) {
            $this->addToAssertionCount(1);
        }

        $this->expectException(FeedFetchException::class);
        (new Downloader($this->factory([])))->get('http://example.org/');
    }

    private function factory(array $curls): CurlFactory
    {
        $factory = $this->createMock(CurlFactory::class);
        $factory->method('create')->willReturnOnConsecutiveCalls(...$curls ?: [null]);

        return $factory;
    }

    private function curl(int $status, array $headers, string $body, array &$requested): Curl
    {
        $curl = $this->createMock(Curl::class);
        $curl->method('get')->willReturnCallback(function (string $url) use (&$requested): void {
            $requested[] = $url;
        });
        $curl->method('getStatus')->willReturn($status);
        $curl->method('getHeaders')->willReturn($headers);
        $curl->method('getBody')->willReturn($body);

        return $curl;
    }
}
