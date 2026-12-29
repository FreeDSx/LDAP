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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoSessionStatements;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

use function array_map;
use function range;
use function sprintf;

/**
 * A store with its base entry to list from, recording the statements run against it.
 */
trait PdoListFixtureTrait
{
    private const BASE = 'dc=example,dc=com';

    /**
     * Each typedown fixture entry by DN, with its cn, its sn values and its uidNumber values.
     *
     * @var array<string, array{string, list<string>, list<string>}>
     */
    private const TYPEDOWN_ENTRIES = [
        'cn=Alice,dc=example,dc=com' => [
            'Alice',
            ['Smith'],
            ['10'],
        ],
        'cn=bob,dc=example,dc=com' => [
            'bob',
            ['smith'],
            ['-3'],
        ],
        'cn=Carol,dc=example,dc=com' => [
            'Carol',
            [
                'Zed',
                'Adams',
            ],
            [
                '200',
                '7',
            ],
        ],
        'cn=dave,dc=example,dc=com' => [
            'dave',
            [],
            [],
        ],
        'cn=Eve,dc=example,dc=com' => [
            'Eve',
            ['van  Helsing'],
            ['0'],
        ],
        'cn=frank,dc=example,dc=com' => [
            'frank',
            ['Brown'],
            ['1000'],
        ],
        'cn=Gina,dc=example,dc=com' => [
            'Gina',
            ['Brownstone'],
            ['10'],
        ],
        'cn=Hank,ou=people,dc=example,dc=com' => [
            'Hank',
            ['Abbott'],
            ['5'],
        ],
        'cn=Ivy,o=other' => [
            'Ivy',
            ['Aaron'],
            ['1'],
        ],
    ];

    private RecordingPdo $pdo;

    private PdoConfig $listStorage;

    private Container $container;

    private EntryWriter $storage;

    /**
     * Opens a SQLite store with its base entry, leaving the container the subject is resolved from.
     */
    private function openListStore(SubstringIndexMode $substringIndex = SubstringIndexMode::Auto): void
    {
        $storage = PdoConfig::forSqlite(':memory:')->setSubstringIndexMode($substringIndex);
        $pdo = new RecordingPdo('sqlite::memory:');

        foreach ((new PdoSessionStatements($storage))->all() as $statement) {
            $pdo->exec($statement);
        }
        $this->openListStoreOn(
            $pdo,
            $storage,
        );
    }

    /**
     * Opens the store over the given connection with its base entry.
     */
    private function openListStoreOn(
        RecordingPdo $pdo,
        PdoConfig $storage,
    ): void {
        $this->pdo = $pdo;
        $this->listStorage = $storage;
        $this->container = $this->listContainer();
        $this->container->get(PdoSchema::class)->apply(
            $this->pdo,
            $this->container->get(SubstringIndexInterface::class),
        );
        KeyedNamingContexts::in($this->container);
        $this->storage = $this->container->get(EntryWriter::class);

        $this->store(
            self::BASE,
            new Attribute(
                'dc',
                'example',
            ),
        );
    }

    /**
     * @param array<class-string, object> $instances
     */
    private function listContainer(
        array $instances = [],
        ?ReplicationConfig $replication = null,
    ): Container {
        $options = TestServerOptions::forStorage($this->listStorage);
        $options->getSchemaConfig()->setSources(
            SchemaResource::Core,
            SchemaResource::Nis,
        );

        if ($replication !== null) {
            $options->setReplicationConfig($replication);
        }

        return Container::forServer(
            $options,
            [
                PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo),
                ...$instances,
            ],
        );
    }

    private function store(
        string $dn,
        Attribute ...$attributes,
    ): void {
        $this->storage->store(EntryFixture::withUuid(new Entry(
            new Dn($dn),
            ...$attributes,
        )));
    }

    private function storeUnsorted(
        int $i,
        Attribute ...$attributes,
    ): void {
        $this->store(
            self::unsortedDn($i),
            ...$attributes,
        );
    }

    private static function unsortedDn(int $i): string
    {
        return sprintf(
            'cn=e%05d,%s',
            $i,
            self::BASE,
        );
    }

    /**
     * @return list<string>
     */
    private static function unsortedRange(
        int $from,
        int $to,
    ): array {
        return array_map(
            self::unsortedDn(...),
            range(
                $from,
                $to,
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function storeMembers(int $count): array
    {
        $members = [];
        for ($i = 0; $i < $count; $i++) {
            $dn = "cn=member$i," . self::BASE;
            $this->store($dn);
            $members[] = $dn;
        }

        return $members;
    }

    /**
     * Entries holding several values, none, or values spelled unlike their stored form, below the base and beside it.
     */
    private function storeTypedownList(): void
    {
        $this->store(
            'ou=people,dc=example,dc=com',
            new Attribute(
                'ou',
                'people',
            ),
        );
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );

        foreach (self::TYPEDOWN_ENTRIES as $dn => [$cn, $surnames, $uidNumbers]) {
            $attributes = [new Attribute(
                'cn',
                $cn,
            )];
            if ($surnames !== []) {
                $attributes[] = new Attribute(
                    'sn',
                    ...$surnames,
                );
            }
            if ($uidNumbers !== []) {
                $attributes[] = new Attribute(
                    'uidNumber',
                    ...$uidNumbers,
                );
            }
            $this->store(
                $dn,
                ...$attributes,
            );
        }
    }

    private function subtreeScope(): ListScope
    {
        return new ListScope(
            baseDn: new Dn(self::BASE),
            subtree: true,
        );
    }

    private function matching(
        FilterInterface $filter,
        bool $subtree = true,
    ): StorageListOptions {
        return new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(self::BASE),
                subtree: $subtree,
            ),
            filter: $filter,
        );
    }

    /**
     * @return list<string>
     */
    private static function entryDNs(EntryStream $stream): array
    {
        $entryDNs = [];

        foreach ($stream->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        return $entryDNs;
    }
}
