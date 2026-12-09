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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class PdoResourceExhaustionTest extends TestCase
{
    private string $path;

    private PdoConnection $connection;

    private PdoConnectionProviderInterface $provider;

    private WriteEntryInterface $writer;

    private ChangeJournalInterface $journal;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'ldap-memory-test-',
        );
        self::assertNotFalse($path);
        $this->path = $path;
        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::forStorage(PdoConfig::forSqlite($path))
                ->setChangeJournalConfig(new ChangeJournalConfig()),
        ));
        $this->connection = $container->get(PdoConnection::class);
        $this->provider = $container->get(PdoConnectionProviderInterface::class);
        $this->writer = $container->get(WriteEntryInterface::class);
        $this->journal = $container->get(ChangeJournalInterface::class);
    }

    protected function tearDown(): void
    {
        if (isset($this->connection)) {
            $this->connection->reset();
        }
        if (!isset($this->path)) {
            return;
        }
        foreach ([$this->path, $this->path . '-wal', $this->path . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }
    }

    public function test_a_swallowed_memory_failure_that_rolled_back_the_transaction_cannot_autocommit_later_writes(): void
    {
        $original = $this->provider->get();
        $failure = DriverFailure::of(7);

        try {
            $this->connection->atomic(function () use ($failure): void {
                $this->storeNamed('Outer');
                $this->journal->append(new PendingChange(
                    changeType: ChangeType::Add,
                    dn: new Dn('cn=outer,dc=example,dc=com'),
                    entryUuid: '11111111-1111-4111-8111-111111111111',
                    authzId: AuthzId::anonymous(),
                ));

                try {
                    $this->connection->atomic(function () use ($failure): void {
                        $this->storeNamed('Inner');
                        $this->connection->usingPdo(static function (PDO $pdo) use ($failure): never {
                            $pdo->exec('ROLLBACK');

                            throw $failure;
                        });
                    });
                } catch (StorageResourceExhaustedException $e) {
                    self::assertSame(
                        $failure,
                        $e->getPrevious(),
                    );
                    try {
                        $this->storeNamed('After');
                        self::fail('Expected the broken transaction to refuse the write.');
                    } catch (StorageResourceExhaustedException $blocked) {
                        self::assertSame(
                            $e,
                            $blocked,
                        );
                    }
                }
            });
            self::fail('Expected the outer transaction to fail.');
        } catch (StorageResourceExhaustedException $e) {
            self::assertSame(
                ResultCode::BUSY,
                $e->getCode(),
            );
            self::assertSame(
                $failure,
                $e->getPrevious(),
            );
        }

        self::assertNotSame(
            $original,
            $this->provider->get(),
        );
        self::assertSame(
            0,
            $this->connection->execute('SELECT COUNT(*) FROM entries')->fetchIntColumn(),
        );
        self::assertSame(
            0,
            $this->connection->execute('SELECT COUNT(*) FROM entry_attribute_values')->fetchIntColumn(),
        );
        self::assertSame(
            0,
            $this->journal->latestSeq(),
        );
        $this->storeNamed('Recovered');
        self::assertSame(
            1,
            $this->connection->execute('SELECT COUNT(*) FROM entries')->fetchIntColumn(),
        );
    }

    private function storeNamed(string $cn): void
    {
        $this->writer->store(EntryFixture::withUuid(new Entry(
            new Dn("cn={$cn},dc=example,dc=com"),
            new Attribute(
                'cn',
                $cn,
            ),
        )));
    }
}
