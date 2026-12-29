<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\NamingContextSubstringContractTests;

final class MysqlNamingContextSubstringTest extends TestCase
{
    use MysqlDatabaseTrait;
    use NamingContextSubstringContractTests;

    protected function setUp(): void
    {
        $this->openListStoreOn(
            $this->database->recordingConnection(),
            $this->database->config(),
        );
        $this->subject = $this->container->get(EntryLister::class);
    }
}
