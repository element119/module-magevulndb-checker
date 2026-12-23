<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\ResourceModel;

use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

class FindingRecord extends AbstractDb
{
    public const MAIN_TABLE = 'element119_magevulndb_finding';

    protected function _construct()
    {
        $this->_init(self::MAIN_TABLE, 'finding_id');
    }
}
