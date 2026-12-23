<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model;

class Advisory
{
    public function __construct(
        public readonly string $moduleName,
        public readonly string $advisoryId,
        public readonly string $title,
        public readonly string $published,
        public readonly string $affected,
        public readonly string $severity = 'unscored',
        public readonly string $cvss = '',
        public readonly string $access = '',
        public readonly bool $knownExploited = false,
        public readonly bool $skipVersionCheck = false,
        public readonly bool $abandoned = false,
        public readonly array $composerPackages = [],
        public readonly string $reference = '',
        public readonly string $updateUrl = '',
        public readonly string $cve = '',
        public readonly string $ghsa = '',
        public readonly string $source = 'yaml',
        public readonly ?int $prNumber = null,
        public readonly ?string $prUrl = null
    ) {}

    public function toArray(): array
    {
        return get_object_vars($this);
    }

    public static function fromArray(array $data): self
    {
        return new self(
            (string)($data['moduleName'] ?? ''),
            (string)($data['advisoryId'] ?? ''),
            (string)($data['title'] ?? ''),
            (string)($data['published'] ?? ''),
            (string)($data['affected'] ?? ''),
            (string)($data['severity'] ?? 'unscored'),
            (string)($data['cvss'] ?? ''),
            (string)($data['access'] ?? ''),
            (bool)($data['knownExploited'] ?? false),
            (bool)($data['skipVersionCheck'] ?? false),
            (bool)($data['abandoned'] ?? false),
            array_values(array_map('strval', (array)($data['composerPackages'] ?? []))),
            (string)($data['reference'] ?? ''),
            (string)($data['updateUrl'] ?? ''),
            (string)($data['cve'] ?? ''),
            (string)($data['ghsa'] ?? ''),
            (string)($data['source'] ?? 'yaml'),
            isset($data['prNumber']) ? (int)$data['prNumber'] : null,
            isset($data['prUrl']) ? (string)$data['prUrl'] : null
        );
    }

    public function withPendingPr(int $number, string $url): self
    {
        $data = $this->toArray();
        $data['source'] = 'pending_pr';
        $data['prNumber'] = $number;
        $data['prUrl'] = $url;

        return self::fromArray($data);
    }
}
