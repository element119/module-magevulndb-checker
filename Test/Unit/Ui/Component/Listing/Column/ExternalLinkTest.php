<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Ui\Component\Listing\Column;

use Element119\MageVulnDbChecker\Ui\Component\Listing\Column\ExternalLink;
use Magento\Framework\Escaper;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use PHPUnit\Framework\TestCase;

class ExternalLinkTest extends TestCase
{
    public function testExternalLinkColumnRendersEscapedAnchorForHttpUrls(): void
    {
        $result = $this->prepare(['https://example.com/a?x=1&y="2"', 'http://example.com/b']);

        $this->assertSame(
            '<a href="https://example.com/a?x=1&amp;y=&quot;2&quot;" target="_blank" '
            . 'rel="noopener noreferrer">https://example.com/a?x=1&amp;y=&quot;2&quot;</a>',
            $result['data']['items'][0]['reference']
        );
        $this->assertStringStartsWith('<a href="http://example.com/b"', $result['data']['items'][1]['reference']);
    }

    public function testExternalLinkColumnBlanksNonHttpUrls(): void
    {
        $result = $this->prepare(['javascript:alert(1)', 'ftp://example.com', '', null]);

        foreach ($result['data']['items'] as $item) {
            $this->assertSame('', $item['reference']);
        }
    }

    private function prepare(array $urls): array
    {
        $escaper = $this->createEscaper();
        $column = new ExternalLink(
            $this->createMock(ContextInterface::class),
            $this->createMock(UiComponentFactory::class),
            $escaper,
            [],
            ['name' => 'reference']
        );
        $items = array_map(static fn ($url): array => ['reference' => $url], $urls);

        return $column->prepareDataSource(['data' => ['items' => $items]]);
    }

    private function createEscaper(): Escaper
    {
        $escaper = $this->createMock(Escaper::class);
        $escape = static fn ($value): string => htmlspecialchars((string)$value, ENT_QUOTES);
        $escaper->method('escapeUrl')->willReturnCallback($escape);
        $escaper->method('escapeHtml')->willReturnCallback($escape);
        $escaper->method('escapeJs')->willReturnArgument(0);

        return $escaper;
    }
}
