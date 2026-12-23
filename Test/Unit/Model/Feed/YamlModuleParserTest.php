<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Feed;

use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Model\Advisory\IdGenerator;
use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use Element119\MageVulnDbChecker\Model\Feed\YamlModuleParser;
use PHPUnit\Framework\TestCase;

class YamlModuleParserTest extends TestCase
{
    private const SAMPLE = <<<'YAML'
module: Mageplaza_Smtp
composer:
  - mageplaza/module-smtp
update_url: 'https://github.com/mageplaza/magento-2-smtp'
advisories:
  - title: 'Missing role check exposes logged emails'
    published: '2026-12-23'
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N'
    reference: 'https://github.com/mageplaza/magento-2-smtp/releases/tag/v4.7.28'
    credit: 'Lukasz Bajsarowicz'
    affected: '>=1.1.3,<4.7.28'
YAML;

    private function parser(): YamlModuleParser
    {
        return new YamlModuleParser(new IdGenerator(), new SeverityResolver());
    }

    public function testYamlParserBuildsAdvisoriesWithDerivedIdAndSeverity(): void
    {
        $advisories = $this->parser()->parse(self::SAMPLE, 'yaml');

        $this->assertCount(1, $advisories);
        $a = $advisories[0];
        $this->assertSame('Mageplaza_Smtp', $a->moduleName);
        $this->assertSame('3b4c1383-8f3f-5876-940e-6b0902613188', $a->advisoryId);
        $this->assertSame('medium', $a->severity);
        $this->assertSame('2026-12-23', $a->published);
        $this->assertSame('>=1.1.3,<4.7.28', $a->affected);
        $this->assertSame(['mageplaza/module-smtp'], $a->composerPackages);
        $this->assertSame('https://github.com/mageplaza/magento-2-smtp', $a->updateUrl);
        $this->assertSame('yaml', $a->source);
        $this->assertFalse($a->skipVersionCheck);
    }

    public function testYamlParserUsesExplicitIdWhenPresent(): void
    {
        $explicit = '11111111-2222-5333-8444-555555555555';
        $yaml = "module: A_B\nadvisories:\n"
            . "  - {title: One, affected: '<1', id: '$explicit'}\n"
            . "  - {title: Two, affected: '<1', id: 'not-a-uuid'}\n";

        $advisories = $this->parser()->parse($yaml);

        $this->assertSame($explicit, $advisories[0]->advisoryId);
        $this->assertNotSame('not-a-uuid', $advisories[1]->advisoryId);
        $this->assertSame(36, strlen($advisories[1]->advisoryId));
    }

    public function testYamlParserFlagsSkipVersionCheckForUnconfirmedAndNonstandardModules(): void
    {
        $unconfirmed = $this->parser()->parse(
            "module: A_B\nadvisories:\n  - {title: One, affected: '<1', unconfirmed: true}\n"
        );
        $nonstandard = $this->parser()->parse(
            "module: A_B\nversion_scheme: nonstandard\nadvisories:\n  - {title: One, affected: '<1'}\n"
        );

        $this->assertTrue($unconfirmed[0]->skipVersionCheck);
        $this->assertTrue($nonstandard[0]->skipVersionCheck);
    }

    public function testYamlParserReturnsEmptyArrayForUnknownModulePlaceholder(): void
    {
        $this->assertSame([], $this->parser()->parse("module: '?'\nadvisories:\n  - {title: One, affected: '<1'}\n"));
    }

    public function testYamlParserThrowsOnInvalidYamlOrMissingModuleKey(): void
    {
        $parser = $this->parser();

        try {
            $parser->parse("module: [unclosed\n");
            $this->fail('Expected FeedParseException for invalid YAML');
        } catch (FeedParseException) {
            $this->addToAssertionCount(1);
        }

        $this->expectException(FeedParseException::class);
        $parser->parse("advisories:\n  - {title: One, affected: '<1'}\n");
    }

    public function testYamlParserSkipsMalformedAdvisoriesAndHandlesDates(): void
    {
        $yaml = "module: A_B\nadvisories:\n  - {affected: '<1'}\n  - {title: Two}\n"
            . "  - {title: Three, affected: '<2', published: 2026-12-23, severity: High}\n";

        $advisories = $this->parser()->parse($yaml);

        $this->assertCount(1, $advisories);
        $this->assertSame('2026-12-23', $advisories[0]->published);
        $this->assertSame('high', $advisories[0]->severity);
    }
}
