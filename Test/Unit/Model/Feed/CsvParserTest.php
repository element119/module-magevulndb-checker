<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Feed;

use Element119\MageVulnDbChecker\Exception\FeedParseException;
use Element119\MageVulnDbChecker\Model\Advisory\IdGenerator;
use Element119\MageVulnDbChecker\Model\Feed\CsvParser;
use PHPUnit\Framework\TestCase;

class CsvParserTest extends TestCase
{
    private const HEADER = "Name,Fixed in,Relevant URI,Reference,Update URL\n";

    private CsvParser $parser;

    protected function setUp(): void
    {
        $this->parser = new CsvParser(new IdGenerator());
    }

    public function testCsvParserMapsFixedInToUpperBoundConstraint(): void
    {
        $advisories = $this->parser->parse(
            self::HEADER . "Vendor_Mod,1.2.3,/x,https://ref.example,https://upd.example\n"
        );

        $this->assertCount(1, $advisories);
        $a = $advisories[0];
        $this->assertSame('Vendor_Mod', $a->moduleName);
        $this->assertSame('<1.2.3', $a->affected);
        $this->assertSame('Fixed in 1.2.3', $a->title);
        $this->assertSame((new IdGenerator())->generate('Vendor_Mod', 'Fixed in 1.2.3'), $a->advisoryId);
        $this->assertSame('unscored', $a->severity);
        $this->assertSame('csv', $a->source);
        $this->assertSame('https://ref.example', $a->reference);
        $this->assertSame('https://upd.example', $a->updateUrl);
        $this->assertFalse($a->skipVersionCheck);
    }

    public function testCsvParserTreatsEmptyFixedInAsAllVersionsAffected(): void
    {
        $advisories = $this->parser->parse(self::HEADER . "\nVendor_Mod,,,,\n\n");

        $this->assertCount(1, $advisories);
        $this->assertSame('*', $advisories[0]->affected);
        $this->assertSame('No fix available', $advisories[0]->title);
    }

    public function testCsvParserFlagsTrailingQuestionMarkAsSkipVersionCheck(): void
    {
        $advisories = $this->parser->parse(self::HEADER . "Vendor_Mod?,2.0,,,\n");

        $this->assertSame('Vendor_Mod', $advisories[0]->moduleName);
        $this->assertTrue($advisories[0]->skipVersionCheck);
    }

    public function testCsvParserThrowsOnUnexpectedHeader(): void
    {
        $this->expectException(FeedParseException::class);

        $this->parser->parse("Foo,Bar\nVendor_Mod,1\n");
    }
}
