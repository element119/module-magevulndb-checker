<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Advisory;

class SeverityResolver
{
    public const RANK = ['critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1, 'unscored' => 0];

    private const CVSS31_PREFIX = 'CVSS:3.1/';
    private const WEIGHTS = [
        'AV' => ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2],
        'AC' => ['L' => 0.77, 'H' => 0.44],
        'UI' => ['N' => 0.85, 'R' => 0.62],
        'C' => ['H' => 0.56, 'L' => 0.22, 'N' => 0.0],
        'I' => ['H' => 0.56, 'L' => 0.22, 'N' => 0.0],
        'A' => ['H' => 0.56, 'L' => 0.22, 'N' => 0.0],
    ];
    private const PRIVILEGES_UNCHANGED = ['N' => 0.85, 'L' => 0.62, 'H' => 0.27];
    private const PRIVILEGES_CHANGED = ['N' => 0.85, 'L' => 0.68, 'H' => 0.5];

    public function resolve(?string $severity, ?string $cvss): string
    {
        $severity = strtolower(trim((string)$severity));

        if ($severity !== '') {
            return $severity;
        }

        $score = $this->calculateCvss31BaseScore((string)$cvss);

        if ($score === null) {
            return 'unscored';
        }

        return match (true) {
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            default => 'low',
        };
    }

    public function calculateCvss31BaseScore(string $vector): ?float
    {
        $metrics = $this->parseMetrics($vector);

        if ($metrics === null) {
            return null;
        }

        $changed = $metrics['S'] === 'C';
        $privileges = ($changed ? self::PRIVILEGES_CHANGED : self::PRIVILEGES_UNCHANGED)[$metrics['PR']];
        $iss = 1 - (1 - self::WEIGHTS['C'][$metrics['C']])
            * (1 - self::WEIGHTS['I'][$metrics['I']])
            * (1 - self::WEIGHTS['A'][$metrics['A']]);
        $impact = $changed ? 7.52 * ($iss - 0.029) - 3.25 * ($iss - 0.02) ** 15 : 6.42 * $iss;
        $exploitability = 8.22 * self::WEIGHTS['AV'][$metrics['AV']] * self::WEIGHTS['AC'][$metrics['AC']]
            * $privileges * self::WEIGHTS['UI'][$metrics['UI']];

        if ($impact <= 0) {
            return 0.0;
        }

        $sum = $impact + $exploitability;

        return $this->roundUp(min($changed ? 1.08 * $sum : $sum, 10.0));
    }

    /**
     * @return array<string, string>|null Null when the vector is not a complete, valid CVSS 3.1 base vector
     */
    private function parseMetrics(string $vector): ?array
    {
        if (!str_starts_with($vector, self::CVSS31_PREFIX)) {
            return null;
        }

        $metrics = [];

        foreach (explode('/', substr($vector, strlen(self::CVSS31_PREFIX))) as $part) {
            $pair = explode(':', $part);

            if (count($pair) === 2) {
                $metrics[$pair[0]] = $pair[1];
            }
        }

        $allowed = self::WEIGHTS + ['PR' => self::PRIVILEGES_UNCHANGED, 'S' => ['U' => 0, 'C' => 0]];

        foreach ($allowed as $metric => $values) {
            if (!isset($metrics[$metric]) || !array_key_exists($metrics[$metric], $values)) {
                return null;
            }
        }

        return $metrics;
    }

    private function roundUp(float $value): float
    {
        $int = (int)round($value * 100000);

        return $int % 10000 === 0 ? $int / 100000 : (floor($int / 10000) + 1) / 10;
    }
}
