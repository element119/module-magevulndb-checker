<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

class EmailFrequency implements OptionSourceInterface
{
    public const NEW_ONLY = 'new_only';
    public const EVERY_SCAN = 'every_scan';

    public function toOptionArray(): array
    {
        return [
            ['value' => self::NEW_ONLY, 'label' => __('New findings only')],
            ['value' => self::EVERY_SCAN, 'label' => __('Every scan with findings')],
        ];
    }
}
