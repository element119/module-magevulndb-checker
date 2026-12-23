<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Advisory;

use Element119\MageVulnDbChecker\Model\Advisory\IdGenerator;
use PHPUnit\Framework\TestCase;

class IdGeneratorTest extends TestCase
{
    public function testIdGeneratorMatchesUpstreamUuidForKnownAdvisory(): void
    {
        $id = (new IdGenerator())->generate('Mageplaza_Smtp', 'Missing role check exposes logged emails');

        $this->assertSame('3b4c1383-8f3f-5876-940e-6b0902613188', $id);
    }

    public function testIdGeneratorCollapsesWhitespaceInTitle(): void
    {
        $generator = new IdGenerator();

        $this->assertSame(
            $generator->generate('Mageplaza_Smtp', 'Missing role check exposes logged emails'),
            $generator->generate('Mageplaza_Smtp', "  Missing  role\tcheck\n exposes logged   emails ")
        );
    }
}
