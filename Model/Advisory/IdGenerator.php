<?php
/**
 * Copyright © element119. All rights reserved.
 * See LICENCE.txt for licence details.
 */
declare(strict_types=1);

namespace Element119\MageVulnDbChecker\Model\Advisory;

use Ramsey\Uuid\Uuid;

class IdGenerator
{
    private const NAME_PREFIX = 'https://github.com/sansecio/magevulndb/m2/';

    public function generate(string $moduleName, string $title): string
    {
        $normalisedTitle = implode(' ', preg_split('/\s+/', trim($title)));

        return Uuid::uuid5(Uuid::NAMESPACE_URL, self::NAME_PREFIX . $moduleName . '#' . $normalisedTitle)->toString();
    }
}
