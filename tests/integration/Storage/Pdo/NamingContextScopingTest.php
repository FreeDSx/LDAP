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
use Tests\Support\FreeDSx\Ldap\Pdo\NamingContextScopingContractTests;

final class NamingContextScopingTest extends TestCase
{
    use NamingContextScopingContractTests;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(EntryLister::class);
    }

    private function scopesValueSets(): bool
    {
        return true;
    }

    private function filtersWholeContextByKey(): bool
    {
        return true;
    }
}
