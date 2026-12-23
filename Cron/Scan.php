<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Cron;

use Element119\MageVulnDbChecker\Service\ScanRunner;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Psr\Log\LoggerInterface;

class Scan
{
    public function __construct(
        private readonly LoggerInterface $logger,
        private readonly ModuleConfig $moduleConfig,
        private readonly ScanRunner $scanRunner
    ) {}

    public function execute(): void
    {
        if (!$this->moduleConfig->isEnabled()) {
            return;
        }

        try {
            $this->scanRunner->run();
        } catch (\Throwable $exception) {
            $this->logger->error('MageVulnDB cron scan failed: ' . $exception->getMessage());
        }
    }
}
