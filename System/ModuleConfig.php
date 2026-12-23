<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\System;

use Element119\MageVulnDbChecker\Block\Adminhtml\Form\Field\EmailRecipients;
use Element119\MageVulnDbChecker\Block\Adminhtml\Form\Field\IgnoredModules;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Serialize\SerializerInterface;

class ModuleConfig
{
    private const XML_PATH_ENABLED = 'system/magevulndb_checker/enabled';
    private const XML_PATH_CRON_SCHEDULE = 'system/magevulndb_checker/cron_schedule';
    private const XML_PATH_INCLUDE_DISABLED_MODULES = 'system/magevulndb_checker/include_disabled_modules';
    private const XML_PATH_ARCHIVE_URL = 'system/magevulndb_checker/archive_url';
    private const XML_PATH_CSV_FALLBACK_ENABLED = 'system/magevulndb_checker/csv_fallback_enabled';
    private const XML_PATH_CSV_URL = 'system/magevulndb_checker/csv_url';
    private const XML_PATH_ADMIN_NOTICE_ENABLED = 'system/magevulndb_checker/admin_notice_enabled';
    private const XML_PATH_EMAIL_ENABLED = 'system/magevulndb_checker/email_enabled';
    private const XML_PATH_EMAIL_RECIPIENTS = 'system/magevulndb_checker/email_recipients';
    private const XML_PATH_EMAIL_FREQUENCY = 'system/magevulndb_checker/email_frequency';
    private const XML_PATH_IGNORE_LIST_ENABLED = 'system/magevulndb_checker/ignore_list_enabled';
    private const XML_PATH_IGNORED_MODULES = 'system/magevulndb_checker/ignored_modules';
    private const XML_PATH_PENDING_PRS_ENABLED = 'system/magevulndb_checker/pending_prs_enabled';
    private const XML_PATH_GITHUB_TOKEN = 'system/magevulndb_checker/github_token';
    private const XML_PATH_GITHUB_API_URL = 'system/magevulndb_checker/github_api_url';

    public function __construct(
        private readonly EncryptorInterface $encryptor,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly SerializerInterface $serializer
    ) {}

    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ENABLED);
    }

    public function getCronSchedule(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_CRON_SCHEDULE);
    }

    public function getArchiveUrl(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_ARCHIVE_URL);
    }

    public function isCsvFallbackEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_CSV_FALLBACK_ENABLED);
    }

    public function getCsvUrl(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_CSV_URL);
    }

    public function shouldIncludeDisabledModules(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_INCLUDE_DISABLED_MODULES);
    }

    public function isAdminNoticeEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ADMIN_NOTICE_ENABLED);
    }

    public function isEmailEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_EMAIL_ENABLED);
    }

    public function getEmailRecipients(): array
    {
        return $this->getColumnValues(self::XML_PATH_EMAIL_RECIPIENTS, EmailRecipients::EMAIL_ADDRESS);
    }

    public function getEmailFrequency(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_EMAIL_FREQUENCY);
    }

    public function isIgnoreListEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_IGNORE_LIST_ENABLED);
    }

    public function getIgnoredModules(): array
    {
        if (!$this->isIgnoreListEnabled()) {
            return [];
        }

        return $this->getColumnValues(self::XML_PATH_IGNORED_MODULES, IgnoredModules::MODULE_NAME);
    }

    public function isPendingPrFeedEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_PENDING_PRS_ENABLED);
    }

    public function getGithubToken(): string
    {
        $token = (string)$this->scopeConfig->getValue(self::XML_PATH_GITHUB_TOKEN);

        return $token === '' ? '' : (string)$this->encryptor->decrypt($token);
    }

    public function getGithubApiUrl(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_GITHUB_API_URL);
    }

    private function getColumnValues(string $path, string $column): array
    {
        $rows = $this->scopeConfig->getValue($path);

        if ($rows === null || $rows === '') {
            return [];
        }

        if (!is_array($rows)) {
            $rows = $this->serializer->unserialize($rows);
        }

        $values = [];

        foreach ((array)$rows as $row) {
            $value = trim((string)($row[$column] ?? ''));

            if ($value !== '') {
                $values[] = $value;
            }
        }

        return $values;
    }
}
