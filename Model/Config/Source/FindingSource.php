<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Config\Source;

use Element119\MageVulnDbChecker\Model\Feed\FeedSnapshot;
use Magento\Framework\Data\OptionSourceInterface;

class FindingSource implements OptionSourceInterface
{
    public const PENDING_PR = 'pending_pr';

    public function toOptionArray(): array
    {
        return [
            ['value' => FeedSnapshot::SOURCE_YAML, 'label' => __('MageVulnDB')],
            ['value' => FeedSnapshot::SOURCE_CSV, 'label' => __('MageVulnDB CSV (frozen)')],
            ['value' => self::PENDING_PR, 'label' => __('Pending PR (experimental)')],
        ];
    }
}
