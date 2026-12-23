<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Block\Adminhtml;

use Element119\MageVulnDbChecker\Model\Feed\FeedSnapshot;
use Element119\MageVulnDbChecker\Service\ScanRunner;
use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use Magento\Framework\FlagManager;

class LastScan extends Template
{
    public function __construct(
        Context $context,
        private readonly FlagManager $flagManager,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getSummary(): ?array
    {
        $data = $this->flagManager->getFlagData(ScanRunner::FLAG_CODE);

        return is_array($data) ? $data : null;
    }

    public function getSourceLabel(array $summary): string
    {
        $source = $summary['feedSource'] ?? null;

        if ($source === FeedSnapshot::SOURCE_CSV) {
            return (string)__('CSV fallback');
        }

        if ($source === FeedSnapshot::SOURCE_YAML) {
            return empty($summary['feedFresh']) ? (string)__('YAML (cached)') : (string)__('YAML');
        }

        return (string)__('None');
    }
}
