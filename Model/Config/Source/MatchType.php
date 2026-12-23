<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Config\Source;

use Element119\MageVulnDbChecker\Model\Matcher\Finding;
use Magento\Framework\Data\OptionSourceInterface;

class MatchType implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => Finding::MATCH_VERSION, 'label' => __('Version affected')],
            ['value' => Finding::MATCH_UNKNOWN, 'label' => __('Version unknown — verify manually')],
            ['value' => Finding::MATCH_NAME_ONLY, 'label' => __('Name only — unconfirmed')],
        ];
    }
}
