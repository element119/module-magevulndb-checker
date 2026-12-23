<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Http;

use Element119\MageVulnDbChecker\Exception\FeedFetchException;
use Magento\Framework\HTTP\Client\CurlFactory;

class Downloader
{
    public const DEFAULT_TIMEOUT = 30;

    private const MAX_REDIRECTS = 3;
    private const REDIRECT_STATUSES = [301, 302, 303, 307, 308];
    private const USER_AGENT = 'element119-magevulndb-checker';

    public function __construct(
        private readonly CurlFactory $curlFactory
    ) {}

    /**
     * Redirects are followed manually.
     * Curl::getStatus() reports the first hop's status when curl follows them.
     *
     * @param array<string,string> $headers
     * @throws FeedFetchException
     */
    public function get(string $url, array $headers = [], int $timeout = self::DEFAULT_TIMEOUT): Response
    {
        $this->assertHttps($url);
        $headers += ['User-Agent' => self::USER_AGENT];

        for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
            $response = $this->request($url, $headers, $timeout);
            $location = $response->headers['location'] ?? '';

            if (!in_array($response->status, self::REDIRECT_STATUSES, true) || $location === '') {
                return $response;
            }

            $next = $this->resolveUrl($url, $location);
            $this->assertHttps($next);

            if (parse_url($next, PHP_URL_HOST) !== parse_url($url, PHP_URL_HOST)) {
                $headers = array_diff_key($headers, array_flip(
                    array_filter(array_keys($headers), static fn ($name) => strtolower((string)$name) === 'authorization')
                ));
            }

            $url = $next;
        }

        throw new FeedFetchException('Too many redirects while fetching ' . $url);
    }

    private function request(string $url, array $headers, int $timeout): Response
    {
        $curl = $this->curlFactory->create();
        $curl->setTimeout($timeout);
        $curl->setOptions([CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS]);

        foreach ($headers as $name => $value) {
            $curl->addHeader((string)$name, $value);
        }

        try {
            $curl->get($url);

            return new Response(
                (int)$curl->getStatus(),
                (string)$curl->getBody(),
                array_change_key_case((array)$curl->getHeaders(), CASE_LOWER)
            );
        } catch (\Exception $e) {
            throw new FeedFetchException('Failed to fetch ' . $url . ': ' . $e->getMessage(), 0, $e);
        }
    }

    private function assertHttps(string $url): void
    {
        if (strtolower((string)parse_url($url, PHP_URL_SCHEME)) !== 'https') {
            throw new FeedFetchException('Only https URLs are allowed: ' . $url);
        }
    }

    private function resolveUrl(string $current, string $location): string
    {
        if (parse_url($location, PHP_URL_SCHEME) !== null) {
            return $location;
        }

        $parts = parse_url($current);
        $origin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');

        if (str_starts_with($location, '//')) {
            return $parts['scheme'] . ':' . $location;
        }

        if (str_starts_with($location, '/')) {
            return $origin . $location;
        }

        $dir = rtrim(dirname($parts['path'] ?? '/'), '/');

        return $origin . $dir . '/' . $location;
    }
}
