<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Test\Unit\Controller\Adminhtml\Scan;

use Element119\MageVulnDbChecker\Controller\Adminhtml\Scan\Run;
use Element119\MageVulnDbChecker\Service\ScanResult;
use Element119\MageVulnDbChecker\Service\ScanRunner;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Backend\Model\View\Result\RedirectFactory;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Message\ManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class RunTest extends TestCase
{
    private ManagerInterface $messageManager;
    private Redirect $redirect;
    private Context $context;

    protected function setUp(): void
    {
        $this->messageManager = $this->createMock(ManagerInterface::class);
        $this->redirect = $this->createMock(Redirect::class);
        $redirectFactory = $this->createMock(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($this->redirect);
        $this->context = $this->createMock(Context::class);
        $this->context->method('getMessageManager')->willReturn($this->messageManager);
        $this->context->method('getResultRedirectFactory')->willReturn($redirectFactory);
    }

    public function testRunControllerRunsScanAndRedirectsToGridWithSuccessMessage(): void
    {
        $runner = $this->createMock(ScanRunner::class);
        $runner->expects($this->once())->method('run')->willReturn(
            new ScanResult(true, 'yaml', true, 10, 0, 3, 1, 'Scan completed.')
        );
        $this->messageManager->expects($this->once())
            ->method('addSuccessMessage')
            ->with($this->callback(static fn ($m): bool => (string)$m === 'Scan complete: 3 finding(s), 1 new.'));
        $this->messageManager->expects($this->never())->method('addErrorMessage');
        $this->messageManager->expects($this->never())->method('addNoticeMessage');
        $this->redirect->expects($this->once())->method('setPath')->with('magevulndb_checker/findings/index');

        $controller = new Run($this->context, $this->createMock(LoggerInterface::class), $runner);

        $this->assertInstanceOf(HttpPostActionInterface::class, $controller);
        $this->assertSame($this->redirect, $controller->execute());
    }

    public function testRunControllerAddsNoticeWhenFeedWasNotFresh(): void
    {
        $runner = $this->createMock(ScanRunner::class);
        $runner->method('run')->willReturn(new ScanResult(true, 'yaml', false, 10, 0, 3, 1, 'Scan completed.'));
        $this->messageManager->expects($this->once())->method('addSuccessMessage');
        $this->messageManager->expects($this->once())
            ->method('addNoticeMessage')
            ->with($this->callback(static fn ($m): bool => str_contains((string)$m, 'Using cached advisory data')));

        (new Run($this->context, $this->createMock(LoggerInterface::class), $runner))->execute();
    }

    /**
     * @dataProvider failureProvider
     */
    public function testRunControllerAddsErrorMessageWhenScanFails(
        ?ScanResult $result,
        string $expectedMessage
    ): void {
        $runner = $this->createMock(ScanRunner::class);

        if ($result === null) {
            $runner->method('run')->willThrowException(new \RuntimeException('secret internals'));
        } else {
            $runner->method('run')->willReturn($result);
        }

        $this->messageManager->expects($this->never())->method('addSuccessMessage');
        $this->messageManager->expects($this->once())
            ->method('addErrorMessage')
            ->with($this->callback(static fn ($m): bool => (string)$m === $expectedMessage));
        $this->redirect->expects($this->once())->method('setPath')->with('magevulndb_checker/findings/index');

        $controller = new Run($this->context, $this->createMock(LoggerInterface::class), $runner);

        $this->assertSame($this->redirect, $controller->execute());
    }

    public static function failureProvider(): array
    {
        return [
            'scan result failure' => [
                new ScanResult(false, null, false, 0, 0, 0, 0, 'A scan is already running.'),
                'A scan is already running.',
            ],
            'runner throws' => [null, 'Scan failed: see system log'],
        ];
    }
}
