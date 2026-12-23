<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Block\Adminhtml\Form\Field;

use Magento\Config\Block\System\Config\Form\Field\FieldArray\AbstractFieldArray;

class IgnoredModules extends AbstractFieldArray
{
    public const MODULE_NAME = 'module_name';

    protected function _prepareToRender(): void
    {
        $this->addColumn(
            self::MODULE_NAME,
            [
                'label' => __('Module Name'),
                'class' => 'required-entry validate-no-html-tags',
            ]
        );

        $this->_addAfter = false;
        $this->_addButtonLabel = __('Add Module');
    }
}
