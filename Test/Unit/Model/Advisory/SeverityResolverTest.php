<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Advisory;

use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use PHPUnit\Framework\TestCase;

class SeverityResolverTest extends TestCase
{
    private const CRITICAL = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

    public function testSeverityResolverPrefersExplicitSeverity(): void
    {
        $this->assertSame('low', (new SeverityResolver())->resolve('Low', self::CRITICAL));
    }

    /**
     * @dataProvider knownVectorProvider
     */
    public function testCvss31BaseScoreMatchesKnownVectors(string $vector, float $score, string $severity): void
    {
        $resolver = new SeverityResolver();

        $this->assertSame($score, $resolver->calculateCvss31BaseScore($vector));
        $this->assertSame($severity, $resolver->resolve(null, $vector));
    }

    public static function knownVectorProvider(): array
    {
        return [
            [self::CRITICAL, 9.8, 'critical'],
            ['CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N', 6.5, 'medium'],
            ['CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N', 4.4, 'medium'],
        ];
    }

    public function testSeverityResolverReturnsUnscoredForCvss40AndMissingData(): void
    {
        $resolver = new SeverityResolver();

        $this->assertSame('unscored', $resolver->resolve(null, 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'));
        $this->assertSame('unscored', $resolver->resolve(null, 'garbage'));
        $this->assertSame('unscored', $resolver->resolve(null, 'CVSS:3.1/AV:N/AC:L'));
        $this->assertSame('unscored', $resolver->resolve(null, null));
        $this->assertSame('unscored', $resolver->resolve('', ''));
        $this->assertNull($resolver->calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:L'));
    }
}
