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
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class MysqlPendingLinkTest extends TestCase
{
    private const TEAM = 'cn=team,dc=example,dc=com';

    private const ALICE = 'cn=alice,dc=example,dc=com';

    private ?ThrowawayMysqlDatabase $database = null;

    private Container $subject;

    private Container $other;

    protected function setUp(): void
    {
        $database = ThrowawayMysqlDatabase::create();

        if ($database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }
        $this->database = $database;
        $this->subject = KeyedNamingContexts::in(
            Container::forServer(TestServerOptions::forStorage($database->config())),
        );
        $this->other = KeyedNamingContexts::in(
            Container::forServer(TestServerOptions::forStorage($database->config())),
        );
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }

    public function test_a_value_another_connection_parked_after_the_transaction_began_is_linked(): void
    {
        $this->subject->get(TransactionalWriteInterface::class)->atomic(function (): void {
            self::assertNull($this->find(self::ALICE));

            $this->other->get(WriteEntryInterface::class)->store(Entry::fromArray(
                self::TEAM,
                [
                    'cn' => ['team'],
                    'member' => [self::ALICE],
                    'entryUUID' => ['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'],
                ],
            ));
            $this->subject->get(WriteEntryInterface::class)->store(Entry::fromArray(
                self::ALICE,
                [
                    'cn' => ['alice'],
                    'entryUUID' => ['bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'],
                ],
            ));
        });

        self::assertSame(
            [self::ALICE],
            $this->find(self::TEAM)?->get('member')?->getValues(),
        );
    }

    private function find(string $dn): ?Entry
    {
        return $this->subject->get(ReadEntryInterface::class)->find((new Dn($dn))->normalize());
    }
}
