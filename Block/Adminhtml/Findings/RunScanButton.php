<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Block\Adminhtml\Findings;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Escaper;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\Control\ButtonProviderInterface;

class RunScanButton implements ButtonProviderInterface
{
    public function __construct(
        private readonly AuthorizationInterface $authorization,
        private readonly Escaper $escaper,
        private readonly UrlInterface $urlBuilder
    ) {}

    public function getButtonData(): array
    {
        if (!$this->authorization->isAllowed('Element119_MageVulnDbChecker::run')) {
            return [];
        }

        $confirmMessage = $this->escaper->escapeJs(
            $this->escaper->escapeHtml(__('Run a vulnerability scan now? This may take a minute.'))
        );

        return [
            'label' => __('Run Scan Now'),
            'class' => 'primary',
            'on_click' => 'deleteConfirm(\'' . $confirmMessage . '\', \''
                . $this->urlBuilder->getUrl('magevulndb_checker/scan/run') . '\', {"data": {}})',
            'sort_order' => 10,
        ];
    }
}
