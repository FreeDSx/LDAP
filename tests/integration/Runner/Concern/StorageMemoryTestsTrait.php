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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;

use function array_map;
use function range;
use function str_repeat;

trait StorageMemoryTestsTrait
{
    public function testAWriteThatRunsSqliteOutOfMemoryIsAnsweredBusyStoresNothingAndTheNextWriteSucceeds(): void
    {
        // The server's own work fits in a megabyte with room to spare, while a two megabyte entry needs over two.
        $this->createServerProcess(
            'tcp',
            [
                '--storage=sqlite',
                '--sqlite-heap-limit=1048576',
            ],
        );

        try {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->create(Entry::fromArray(
                'cn=heavy,dc=foo,dc=bar',
                [
                    'cn' => 'heavy',
                    'sn' => 'Test',
                    'objectClass' => 'inetOrgPerson',
                    'description' => array_map(
                        static fn(int $i): string => $i . str_repeat(
                            'x',
                            32_000,
                        ),
                        range(
                            1,
                            64,
                        ),
                    ),
                ],
            )));
            self::fail('Expected the write to run SQLite out of memory.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::BUSY,
                $e->getCode(),
            );
        }
        $this->asAdmin(static fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=after,dc=foo,dc=bar',
            [
                'cn' => 'after',
                'sn' => 'Test',
                'objectClass' => 'inetOrgPerson',
            ],
        )));

        self::assertSame(
            [false, true],
            [
                $this->ldapClient()->read('cn=heavy,dc=foo,dc=bar') !== null,
                $this->ldapClient()->read('cn=after,dc=foo,dc=bar') !== null,
            ],
        );
    }
}
