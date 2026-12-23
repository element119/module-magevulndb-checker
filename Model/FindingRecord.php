<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model;

use Element119\MageVulnDbChecker\Model\ResourceModel\FindingRecord as FindingRecordResourceModel;
use Magento\Framework\Model\AbstractModel;

class FindingRecord extends AbstractModel
{
    protected function _construct()
    {
        $this->_init(FindingRecordResourceModel::class);
    }
}
