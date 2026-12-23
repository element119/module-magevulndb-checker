<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Cron;

use Element119\MageVulnDbChecker\Cron\Scan;
use Element119\MageVulnDbChecker\Service\ScanRunner;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class ScanTest extends TestCase
{
    public function testCronSkipsWhenModuleDisabled(): void
    {
        $config = $this->createMock(ModuleConfig::class);
        $config->method('isEnabled')->willReturn(false);
        $runner = $this->createMock(ScanRunner::class);
        $runner->expects($this->never())->method('run');

        (new Scan($this->createMock(LoggerInterface::class), $config, $runner))->execute();
    }
}
