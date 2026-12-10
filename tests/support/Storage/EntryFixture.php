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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;
use function array_values;
use function md5;

/**
 * Gives fixtures the entryUUID storage requires and resolves the in-memory stores that hold them from the container.
 */
final class EntryFixture
{
    private function __construct() {}

    /**
     * Derived from the DN so storing a DN again is the same entry, while an entry already carrying one keeps it.
     */
    public static function withUuid(Entry $entry): Entry
    {
        if (!$entry->has(AttributeTypeOid::NAME_ENTRY_UUID)) {
            $entry->set(
                AttributeTypeOid::NAME_ENTRY_UUID,
                Uuid::fromBinary(md5(
                    $entry->getDn()->normalizedString(),
                    true,
                )),
            );
        }

        return $entry;
    }

    /**
     * @return list<Entry>
     */
    public static function allWithUuid(Entry ...$entries): array
    {
        return array_values(array_map(
            self::withUuid(...),
            $entries,
        ));
    }

    /**
     * An in-memory store on stock options holding the given entries, each given the entryUUID it requires.
     */
    public static function inMemoryStorage(Entry ...$entries): InMemoryStorage
    {
        return self::inMemoryStorageOn(
            TestServerOptions::defaults(),
            ...$entries,
        );
    }

    /**
     * An in-memory store on the given options, for a test whose schema decides which attributes link.
     */
    public static function inMemoryStorageOn(
        ServerOptions $options,
        Entry ...$entries,
    ): InMemoryStorage {
        $storage = Container::forServer($options)->get(InMemoryStorage::class);

        foreach (self::allWithUuid(...$entries) as $entry) {
            $storage->store($entry);
        }

        return $storage;
    }
}
