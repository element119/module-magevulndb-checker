<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Config\Source;

use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use Magento\Framework\Data\OptionSourceInterface;

class Severity implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => SeverityResolver::RANK['critical'], 'label' => __('Critical')],
            ['value' => SeverityResolver::RANK['high'], 'label' => __('High')],
            ['value' => SeverityResolver::RANK['medium'], 'label' => __('Medium')],
            ['value' => SeverityResolver::RANK['low'], 'label' => __('Low')],
            ['value' => SeverityResolver::RANK['unscored'], 'label' => __('Unscored')],
        ];
    }
}
