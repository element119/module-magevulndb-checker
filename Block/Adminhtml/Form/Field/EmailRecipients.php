<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Block\Adminhtml\Form\Field;

use Magento\Config\Block\System\Config\Form\Field\FieldArray\AbstractFieldArray;

class EmailRecipients extends AbstractFieldArray
{
    public const EMAIL_ADDRESS = 'email_address';

    protected function _prepareToRender(): void
    {
        $this->addColumn(
            self::EMAIL_ADDRESS,
            [
                'label' => __('Email Address'),
                'class' => 'required-entry validate-email',
            ]
        );

        $this->_addAfter = false;
        $this->_addButtonLabel = __('Add Email Address');
    }
}
