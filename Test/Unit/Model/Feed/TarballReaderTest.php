<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Feed;

use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Model\Feed\TarballReader;
use PHPUnit\Framework\TestCase;

class TarballReaderTest extends TestCase
{
    private TarballReader $reader;

    protected function setUp(): void
    {
        $this->reader = new TarballReader();
    }

    public function testTarballReaderReturnsOnlyMatchingM2YamlEntries(): void
    {
        $tar = $this->entry('repo-main/m2/Vendor_A.yaml', "module: Vendor_A\n")
            . $this->entry('repo-main/README.md', 'readme')
            . $this->entry('repo-main/m2/sub/Vendor_B.yaml', 'nested')
            . $this->entry('Vendor_C.yaml', 'prefixed', '0', 'repo-main/m2')
            . $this->entry('x', "module: Vendor_D\n", '0', '', "path=repo-main/m2/Vendor_D.yaml\n");

        $result = $this->reader->extractYaml($this->gz($tar));

        $this->assertSame([
            'repo-main/m2/Vendor_A.yaml' => "module: Vendor_A\n",
            'repo-main/m2/Vendor_C.yaml' => 'prefixed',
            'repo-main/m2/Vendor_D.yaml' => "module: Vendor_D\n",
        ], $result);
    }

    public function testTarballReaderSkipsPaxGlobalHeaderAndDirectories(): void
    {
        $tar = $this->entry('pax_global_header', "52 comment=abc\n", 'g')
            . $this->entry('repo-main/m2/', '', '5')
            . $this->entry('repo-main/m2/Vendor_A.yaml', 'a');

        $this->assertSame(['repo-main/m2/Vendor_A.yaml' => 'a'], $this->reader->extractYaml($this->gz($tar)));
    }

    public function testTarballReaderThrowsOnInvalidGzipData(): void
    {
        $this->expectException(FeedParseException::class);

        $this->reader->extractYaml('definitely not gzip');
    }

    public function testTarballReaderThrowsOnTruncatedArchive(): void
    {
        $this->expectException(FeedParseException::class);

        $this->reader->extractYaml(gzencode(substr($this->entry('repo-main/m2/Vendor_A.yaml', str_repeat('a', 600)), 0, 700)));
    }

    private function gz(string $tar): string
    {
        return gzencode($tar . str_repeat("\0", 1024));
    }

    private function entry(
        string $name,
        string $content,
        string $type = '0',
        string $prefix = '',
        ?string $pax = null
    ): string {
        $out = '';

        if ($pax !== null) {
            // pax record: "<len> path=...\n" where len includes itself
            $record = ' ' . rtrim($pax, "\n") . "\n";
            $len = strlen($record) + 1;
            $len = strlen($record) + strlen((string)$len);
            $out .= $this->block('pax', $len . $record, 'x', '');
        }

        return $out . $this->block($name, $content, $type, $prefix);
    }

    private function block(string $name, string $content, string $type, string $prefix): string
    {
        $header = str_pad($name, 100, "\0")
            . '0000644' . "\0" . '0000000' . "\0" . '0000000' . "\0"
            . sprintf('%011o', strlen($content)) . "\0"
            . '00000000000' . "\0"
            . '        '
            . $type
            . str_repeat("\0", 100)
            . "ustar\0" . '00'
            . str_repeat("\0", 32) . str_repeat("\0", 32)
            . '0000000' . "\0" . '0000000' . "\0"
            . str_pad($prefix, 155, "\0");
        $header = str_pad($header, 512, "\0");
        $checksum = sprintf('%06o', array_sum(array_map('ord', str_split($header)))) . "\0 ";
        $header = substr_replace($header, $checksum, 148, 8);

        return $header . str_pad($content, (int)(ceil(strlen($content) / 512) * 512), "\0");
    }
}
