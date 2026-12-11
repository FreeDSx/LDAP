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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ConfigContextInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
    }

    public function test_an_entry_missing_from_the_directory_is_built_on_the_next_start(): void
    {
        $this->start();
        $this->storage->remove(new Dn('cn=shared,cn=config'));

        $this->start();

        self::assertNotNull($this->storage->find((new Dn('cn=shared,cn=config'))->normalize()));
    }

    public function test_each_entry_keeps_the_uuid_it_was_first_given_across_starts(): void
    {
        $this->start();
        $first = $this->storedUuids();

        $this->start();

        self::assertSame(
            $first,
            $this->storedUuids(),
        );
    }

    public function test_two_servers_give_the_same_configuration_entry_different_uuids(): void
    {
        $this->start();
        $first = $this->storedUuids();
        $this->storage = EntryFixture::inMemoryStorage();

        $this->start();

        self::assertSame(
            [],
            array_intersect(
                $first,
                $this->storedUuids(),
            ),
        );
    }

    private function start(): void
    {
        (new ConfigContextInitializer(
            new ConfigContextBuilder(),
            $this->storage,
            $this->storage,
        ))->initialize();
    }

    /**
     * @return list<string|null>
     */
    private function storedUuids(): array
    {
        return array_map(
            fn(string $dn): ?string => $this->storage->find((new Dn($dn))->normalize())?->getUuid(),
            ['cn=config', 'cn=shared,cn=config'],
        );
    }
}
