<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Model\Config\Backend;

use Element119\MageVulnDbChecker\Model\Config\Backend\CronExpression;
use Magento\Cron\Model\Schedule;
use Magento\Cron\Model\ScheduleFactory;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\TestFramework\Unit\Helper\ObjectManager;
use PHPUnit\Framework\TestCase;

class CronExpressionTest extends TestCase
{
    private function createBackend(string $value): CronExpression
    {
        $scheduleFactory = $this->createMock(ScheduleFactory::class);
        $scheduleFactory->method('create')->willReturnCallback(
            fn () => $this->getMockBuilder(Schedule::class)->disableOriginalConstructor()->onlyMethods([])->getMock()
        );

        $helper = new ObjectManager($this);
        $backend = $helper->getObject(CronExpression::class, ['scheduleFactory' => $scheduleFactory]);
        $backend->setValue($value);

        return $backend;
    }

    public function testCronExpressionBackendAcceptsValidFivePartExpression(): void
    {
        $backend = $this->createBackend("  0   3 * *  1-5 ");
        $backend->beforeSave();

        $this->assertSame('0 3 * * 1-5', $backend->getValue());
    }

    public function testCronExpressionBackendRejectsWrongNumberOfParts(): void
    {
        foreach (['* * * *', '0 3 * * * *'] as $expr) {
            try {
                $this->createBackend($expr)->beforeSave();
                $this->fail('Expected exception for ' . $expr);
            } catch (LocalizedException $e) {
                $this->assertStringContainsString('Invalid cron expression', $e->getMessage());
            }
        }
    }

    /**
     * @dataProvider malformedProvider
     */
    public function testCronExpressionBackendRejectsMalformedPart(string $expr): void
    {
        $this->expectException(LocalizedException::class);
        $this->createBackend($expr)->beforeSave();
    }

    public static function malformedProvider(): array
    {
        return [
            ['abc * * * *'],
            ['*/0 * * * *'],
            ['5- * * * *'],
        ];
    }

    public function testCronExpressionBackendAllowsEmptyValue(): void
    {
        $backend = $this->createBackend('   ');
        $backend->beforeSave();

        $this->assertSame('', $backend->getValue());
    }
}
