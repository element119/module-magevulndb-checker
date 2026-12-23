<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Controller\Adminhtml\Scan;

use Element119\MageVulnDbChecker\Service\ScanRunner;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Psr\Log\LoggerInterface;

class Run extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Element119_MageVulnDbChecker::run';

    public function __construct(
        Context $context,
        private readonly LoggerInterface $logger,
        private readonly ScanRunner $scanRunner
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        try {
            $result = $this->scanRunner->run();

            if ($result->success) {
                $this->messageManager->addSuccessMessage(
                    __('Scan complete: %1 finding(s), %2 new.', $result->findingCount, $result->newFindingCount)
                );

                if (!$result->feedFresh) {
                    $this->messageManager->addNoticeMessage(
                        __('Using cached advisory data from %1', (string)$result->feedSource)
                    );
                }
            } else {
                $this->messageManager->addErrorMessage($result->message);
            }
        } catch (\Throwable $exception) {
            $this->logger->error('MageVulnDB manual scan failed: ' . $exception->getMessage());
            $this->messageManager->addErrorMessage(__('Scan failed: see system log'));
        }

        $resultRedirect = $this->resultRedirectFactory->create();
        $resultRedirect->setPath('magevulndb_checker/findings/index');

        return $resultRedirect;
    }
}
