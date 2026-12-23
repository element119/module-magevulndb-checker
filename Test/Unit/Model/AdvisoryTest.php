<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model;

use Element119\MageVulnDbChecker\Model\Advisory;
use PHPUnit\Framework\TestCase;

class AdvisoryTest extends TestCase
{
    public function testAdvisoryArrayRoundTripPreservesAllFields(): void
    {
        $advisory = new Advisory(
            'Mageplaza_Smtp',
            '3b4c1383-8f3f-5876-940e-6b0902613188',
            'Title',
            '2026-12-23',
            '>=1.1.3,<4.7.28',
            'high',
            'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N',
            'authenticated',
            true,
            true,
            true,
            ['mageplaza/module-smtp'],
            'https://example.com/ref',
            'https://example.com/update',
            'CVE-2026-0001',
            'GHSA-xxxx-xxxx-xxxx',
            'yaml',
            null,
            null
        );

        $this->assertEquals($advisory, Advisory::fromArray($advisory->toArray()));

        $pending = $advisory->withPendingPr(12, 'https://github.com/x/y/pull/12');
        $this->assertSame('pending_pr', $pending->source);
        $this->assertSame(12, $pending->prNumber);
        $this->assertSame('https://github.com/x/y/pull/12', $pending->prUrl);
        $this->assertSame('yaml', $advisory->source);
        $this->assertEquals($pending, Advisory::fromArray($pending->toArray()));

        $minimal = Advisory::fromArray([
            'moduleName' => 'A_B', 'advisoryId' => 'id', 'title' => 't', 'published' => '', 'affected' => '*',
        ]);
        $this->assertSame('unscored', $minimal->severity);
        $this->assertSame([], $minimal->composerPackages);
        $this->assertFalse($minimal->skipVersionCheck);
    }
}
