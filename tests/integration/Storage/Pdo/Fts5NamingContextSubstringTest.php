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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\NamingContextSubstringContractTests;

final class Fts5NamingContextSubstringTest extends TestCase
{
    use NamingContextSubstringContractTests;

    protected function setUp(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }
        $this->openListStore(SubstringIndexMode::Auto);
        $this->subject = $this->container->get(EntryLister::class);
    }
}
