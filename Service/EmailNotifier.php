<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Service;

use Element119\MageVulnDbChecker\Model\Advisory\SeverityResolver;
use Element119\MageVulnDbChecker\Model\Config\Source\EmailFrequency;
use Element119\MageVulnDbChecker\Model\Matcher\Finding;
use Element119\MageVulnDbChecker\System\ModuleConfig;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\Area;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Store\Model\Store;

class EmailNotifier
{
    public const TEMPLATE_ID = 'magevulndb_checker_findings';

    private const MATCH_LABELS = [
        Finding::MATCH_VERSION => 'Version match',
        Finding::MATCH_UNKNOWN => 'Version unknown',
        Finding::MATCH_NAME_ONLY => 'Name only',
    ];

    public function __construct(
        private readonly ModuleConfig $moduleConfig,
        private readonly TransportBuilder $transportBuilder,
        private readonly UrlInterface $backendUrl
    ) {}

    /**
     * @return bool Whether an email was sent
     */
    public function notify(SyncResult $result): bool
    {
        if (!$this->moduleConfig->isEmailEnabled()
            || ($recipients = $this->moduleConfig->getEmailRecipients()) === []
        ) {
            return false;
        }

        $everyScan = $this->moduleConfig->getEmailFrequency() === EmailFrequency::EVERY_SCAN;
        $findings = $everyScan ? $result->findings : $result->newFindings;

        if (($everyScan && $result->total <= 0) || $findings === []) {
            return false;
        }

        $templateVars = [
            'new_count' => count($result->newFindings),
            'total_count' => $result->total,
            'findings' => $this->toRows($findings),
            'grid_url' => $this->backendUrl->getUrl('magevulndb_checker/findings/index', ['_nosecret' => true]),
        ];

        foreach ($recipients as $recipient) {
            $this->transportBuilder->setTemplateIdentifier(self::TEMPLATE_ID)
                ->setTemplateOptions(['area' => Area::AREA_ADMINHTML, 'store' => Store::DEFAULT_STORE_ID])
                ->setTemplateVars($templateVars)
                ->setFromByScope('general')
                ->addTo($recipient)
                ->getTransport()
                ->sendMessage();
        }

        return true;
    }

    /**
     * @param Finding[] $findings
     * @return array[]
     */
    private function toRows(array $findings): array
    {
        usort($findings, static function (Finding $a, Finding $b): int {
            return [SeverityResolver::RANK[$b->advisory->severity] ?? 0, $a->advisory->moduleName]
                <=> [SeverityResolver::RANK[$a->advisory->severity] ?? 0, $b->advisory->moduleName];
        });

        return array_map(fn (Finding $finding): array => [
            'module' => $finding->advisory->moduleName,
            'installed_version' => (string)$finding->module->version,
            'title' => $finding->advisory->title,
            'severity' => $finding->advisory->severity,
            'affected' => $finding->advisory->affected,
            'match_type' => self::MATCH_LABELS[$finding->matchType] ?? $finding->matchType,
            'source' => $finding->advisory->source === 'pending_pr'
                ? 'Pending PR #' . $finding->advisory->prNumber
                : 'Published advisory',
            'reference' => $finding->advisory->reference,
            'update_url' => $finding->advisory->updateUrl,
        ], $findings);
    }
}
