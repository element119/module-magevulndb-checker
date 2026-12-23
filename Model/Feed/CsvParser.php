<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Feed;

use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Model\Advisory;
use Element119\MageVulnDbChecker\Model\Advisory\IdGenerator;

class CsvParser
{
    private const HEADER = ['Name', 'Fixed in', 'Relevant URI', 'Reference', 'Update URL'];

    public function __construct(
        private readonly IdGenerator $idGenerator
    ) {}

    /**
     * @return Advisory[]
     * @throws FeedParseException
     */
    public function parse(string $csv): array
    {
        $lines = preg_split('/\r\n|\n|\r/', ltrim($csv, "\xEF\xBB\xBF"));

        if (str_getcsv((string)array_shift($lines), ',', '"', '') !== self::HEADER) {
            throw new FeedParseException('Unexpected CSV header; expected "' . implode(',', self::HEADER) . '".');
        }

        $advisories = [];

        foreach ($lines as $line) {
            if (trim($line) !== '') {
                $advisories[] = $this->buildAdvisory(str_getcsv($line, ',', '"', ''));
            }
        }

        return $advisories;
    }

    private function buildAdvisory(array $row): Advisory
    {
        $row = array_map(static fn ($value) => trim((string)$value), array_pad($row, count(self::HEADER), ''));
        $name = $row[0];
        $skipVersionCheck = str_ends_with($name, '?');
        $module = $skipVersionCheck ? rtrim($name, '?') : $name;
        $fixedIn = $row[1];
        $title = $fixedIn === '' ? 'No fix available' : 'Fixed in ' . $fixedIn;

        return new Advisory(
            $module,
            $this->idGenerator->generate($module, $title),
            $title,
            '',
            $fixedIn === '' ? '*' : '<' . $fixedIn,
            'unscored',
            '',
            '',
            false,
            $skipVersionCheck,
            false,
            [],
            $row[3],
            $row[4],
            '',
            '',
            'csv'
        );
    }
}
