<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\ResourceModel\FindingRecord;

use Element119\MageVulnDbChecker\Model\FindingRecord;
use Element119\MageVulnDbChecker\Model\ResourceModel\FindingRecord as FindingRecordResourceModel;
use Magento\Framework\Model\ResourceModel\Db\Collection\AbstractCollection;

class Collection extends AbstractCollection
{
    protected $_idFieldName = 'finding_id';

    protected function _construct()
    {
        $this->_init(FindingRecord::class, FindingRecordResourceModel::class);
    }
}
