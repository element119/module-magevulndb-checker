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
use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

class YamlModuleParser
{
    private const UNKNOWN_MODULE = '?';
    private const UUID_PATTERN = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';

    public function __construct(
        private readonly IdGenerator $idGenerator,
        private readonly SeverityResolver $severityResolver
    ) {}

    /**
     * @return Advisory[]
     * @throws FeedParseException
     */
    public function parse(string $yaml, string $source = 'yaml'): array
    {
        try {
            $data = Yaml::parse($yaml);
        } catch (ParseException $e) {
            throw new FeedParseException('Invalid advisory YAML: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($data) || !isset($data['module']) || !is_scalar($data['module'])
            || !isset($data['advisories']) || !is_array($data['advisories'])
        ) {
            throw new FeedParseException('Advisory YAML is missing the "module" or "advisories" key.');
        }

        $module = trim((string)$data['module']);

        if ($module === self::UNKNOWN_MODULE) {
            return [];
        }

        $advisories = [];

        foreach ($data['advisories'] as $entry) {
            if (is_array($entry) && ($advisory = $this->buildAdvisory($module, $data, $entry, $source))) {
                $advisories[] = $advisory;
            }
        }

        return $advisories;
    }

    private function buildAdvisory(string $module, array $moduleData, array $entry, string $source): ?Advisory
    {
        $title = trim((string)($entry['title'] ?? ''));
        $affected = trim((string)($entry['affected'] ?? ''));

        if ($title === '' || $affected === '') {
            return null;
        }

        $explicitId = (string)($entry['id'] ?? '');
        $cvss = (string)($entry['cvss'] ?? '');

        return new Advisory(
            $module,
            preg_match(self::UUID_PATTERN, $explicitId) === 1 ? $explicitId : $this->idGenerator->generate($module, $title),
            $title,
            $this->formatPublished($entry['published'] ?? ''),
            $affected,
            $this->severityResolver->resolve(isset($entry['severity']) ? (string)$entry['severity'] : null, $cvss),
            $cvss,
            (string)($entry['access'] ?? ''),
            ($entry['known_exploited'] ?? false) === true,
            ($moduleData['unconfirmed'] ?? false) === true
                || ($entry['unconfirmed'] ?? false) === true
                || ($moduleData['version_scheme'] ?? '') === 'nonstandard',
            ($moduleData['abandoned'] ?? false) === true,
            array_values(array_map('strval', (array)($moduleData['composer'] ?? []))),
            (string)($entry['reference'] ?? ''),
            (string)($moduleData['update_url'] ?? ''),
            (string)($entry['cve'] ?? ''),
            (string)($entry['ghsa'] ?? ''),
            $source
        );
    }

    private function formatPublished(mixed $published): string
    {
        return is_int($published) ? gmdate('Y-m-d', $published) : (string)$published;
    }
}
