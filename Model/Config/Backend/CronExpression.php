<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Config\Backend;

use Magento\Cron\Model\ScheduleFactory;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;

class CronExpression extends Value
{
    private const PART_COUNT = 5;
    private const PROBE_VALUE = 1;

    public function __construct(
        Context $context,
        Registry $registry,
        ScopeConfigInterface $config,
        TypeListInterface $cacheTypeList,
        private readonly ScheduleFactory $scheduleFactory,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    public function beforeSave()
    {
        $expression = trim((string)preg_replace('/\s+/', ' ', (string)$this->getValue()));
        $this->setValue($expression);

        if ($expression !== '' && !$this->isValid($expression)) {
            throw new LocalizedException(__('Invalid cron expression "%1".', $expression));
        }

        return parent::beforeSave();
    }

    private function isValid(string $expression): bool
    {
        $parts = explode(' ', $expression);

        if (count($parts) !== self::PART_COUNT) {
            return false;
        }

        $schedule = $this->scheduleFactory->create();

        try {
            foreach ($parts as $part) {
                if (preg_match('#/0+(?:\D|$)#', $part) === 1) {
                    return false;
                }

                $schedule->matchCronExpression($part, self::PROBE_VALUE);
            }
        } catch (\Throwable) {
            return false;
        }

        return true;
    }
}
