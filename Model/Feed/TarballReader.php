<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Feed;

use Element119\MageVulnDbChecker\Exception\FeedParseException;

class TarballReader
{
    private const MAX_DECOMPRESSED_BYTES = 20 * 1024 * 1024;
    private const BLOCK = 512;

    /**
     * @return array<string,string> path => contents
     * @throws FeedParseException
     */
    public function extractYaml(string $gzipBytes, string $pathPattern = '#^[^/]+/m2/[A-Za-z0-9_]+\.yaml$#'): array
    {
        $tar = @gzdecode($gzipBytes, self::MAX_DECOMPRESSED_BYTES);

        if ($tar === false) {
            throw new FeedParseException('Feed archive is not valid gzip data or exceeds the size limit.');
        }

        $files = [];
        $length = strlen($tar);
        $offset = 0;
        $paxPath = null;

        while ($offset + self::BLOCK <= $length) {
            $header = substr($tar, $offset, self::BLOCK);

            if (trim($header, "\0") === '') {
                break;
            }

            $size = (int)octdec(trim(substr($header, 124, 12), "\0 "));
            $type = $header[156];
            $dataStart = $offset + self::BLOCK;
            $offset = $dataStart + (int)(ceil($size / self::BLOCK) * self::BLOCK);

            if ($offset > $length && $dataStart + $size > $length) {
                throw new FeedParseException('Feed archive is truncated.');
            }

            $data = substr($tar, $dataStart, $size);

            if ($type === 'g') {
                continue;
            }

            if ($type === 'x') {
                $paxPath = $this->parsePaxPath($data);
                continue;
            }

            $path = $paxPath ?? $this->headerPath($header);
            $paxPath = null;

            if (($type === '0' || $type === "\0") && preg_match($pathPattern, $path) === 1) {
                $files[$path] = $data;
            }
        }

        return $files;
    }

    private function headerPath(string $header): string
    {
        $name = rtrim(substr($header, 0, 100), "\0");
        $prefix = rtrim(substr($header, 345, 155), "\0");

        return $prefix !== '' ? $prefix . '/' . $name : $name;
    }

    private function parsePaxPath(string $data): ?string
    {
        return preg_match('/^\d+ path=([^\n]*)\n/m', $data, $m) === 1 ? $m[1] : null;
    }
}
