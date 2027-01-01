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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class MysqlSubtreeRenameTest extends TestCase
{
    use MysqlDatabaseTrait;

    #[DataProvider('serverProvider')]
    public function test_an_entry_another_connection_added_after_the_transaction_began_is_renamed_too(
        bool $isReplica,
    ): void {
        $subject = $this->serve($isReplica);
        $other = $this->serve($isReplica);
        $this->store(
            $other,
            'ou=team,ou=crew,dc=foo,dc=bar',
            'ou=crew,dc=foo,dc=bar',
        );

        $subject->get(TransactionalWriteInterface::class)->atomic(function () use ($subject, $other): void {
            self::assertFalse($this->exists(
                $subject,
                'cn=late,ou=team,ou=crew,dc=foo,dc=bar',
            ));
            $this->store(
                $other,
                'cn=late,ou=team,ou=crew,dc=foo,dc=bar',
            );
            $subject->get(WriteEntryInterface::class)->renameSubtree(
                new Dn('ou=crew,dc=foo,dc=bar'),
                new Dn('ou=staff,dc=foo,dc=bar'),
            );
        });

        self::assertSame(
            [false, true],
            [
                $this->exists(
                    $subject,
                    'cn=late,ou=team,ou=crew,dc=foo,dc=bar',
                ),
                $this->exists(
                    $subject,
                    'cn=late,ou=team,ou=staff,dc=foo,dc=bar',
                ),
            ],
        );
    }

    public function test_an_entry_more_than_a_thousand_levels_down_is_renamed_too(): void
    {
        $subject = $this->serve(isReplica: false);
        $above = str_repeat(
            'l=1,',
            1049,
        );
        $subject->get(TransactionalWriteInterface::class)->atomic(function () use ($subject): void {
            $dn = 'dc=foo,dc=bar';

            for ($level = 1; $level <= 1050; $level++) {
                $dn = "l=1,{$dn}";
                $this->store(
                    $subject,
                    $dn,
                );
            }
        });

        $subject->get(WriteEntryInterface::class)->renameSubtree(
            new Dn('l=1,dc=foo,dc=bar'),
            new Dn('l=2,dc=foo,dc=bar'),
        );

        self::assertSame(
            [false, true],
            [
                $this->exists(
                    $subject,
                    "{$above}l=1,dc=foo,dc=bar",
                ),
                $this->exists(
                    $subject,
                    "{$above}l=2,dc=foo,dc=bar",
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function serverProvider(): iterable
    {
        yield 'a primary server' => [false];
        yield 'a replica' => [true];
    }

    private function serve(bool $isReplica): Container
    {
        return KeyedNamingContexts::in(Container::forServer($this->options($isReplica)));
    }

    private function options(bool $isReplica): ServerOptions
    {
        return $isReplica
            ? TestServerOptions::replicaOn($this->database->config())
            : TestServerOptions::forStorage($this->database->config());
    }

    private function store(
        Container $server,
        string ...$entryDNs,
    ): void {
        foreach ($entryDNs as $dn) {
            $server->get(WriteEntryInterface::class)
                ->store(EntryFixture::withUuid(new Entry(new Dn($dn))));
        }
    }

    private function exists(
        Container $server,
        string $dn,
    ): bool {
        return $server->get(ReadEntryInterface::class)->exists(new Dn($dn));
    }
}
