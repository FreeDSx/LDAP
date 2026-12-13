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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * In-memory storage under a lookthrough of one, where a bind by name examines only the entries holding that uid.
 */
final class BindNameSearchLimitsSwooleTest extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    public function setUp(): void
    {
        $this->requireSwoole();
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_a_bind_by_uid_binds_and_an_unknown_dn_is_refused_as_invalid_credentials(): void
    {
        $this->startServer();
        $this->giveUid(self::USER_DN);

        self::assertSame(
            [null, ResultCode::INVALID_CREDENTIALS],
            [
                $this->bindFailure('user'),
                $this->bindFailure('cn=nobody,dc=foo,dc=bar'),
            ],
        );
    }

    public function test_a_bind_by_name_searches_under_the_lookthrough_the_directory_reloads(): void
    {
        $this->startServer();
        $this->giveUid(self::USER_DN);
        // A second holder keeps two candidates past a lookthrough of one, and once lifted the name is ambiguous.
        $this->giveUid(self::ADMIN_DN);
        $refusedCode = $this->bindFailure('user');

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Limits->value,
            Change::replace(
                'freeDSxLimitLookthrough',
                '0',
            ),
        )));
        $this->waitForServerOutput('Server configuration reloaded');

        self::assertSame(
            [ResultCode::ADMIN_LIMIT_EXCEEDED, ResultCode::INVALID_CREDENTIALS],
            [$refusedCode, $this->bindFailure('user')],
        );
    }

    private function startServer(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--runner=swoole',
                '--storage=memory',
                '--manager',
                '--log',
                '--max-search-lookthrough=1',
            ],
        );
    }

    private function giveUid(string $dn): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            $dn,
            Change::add(
                'uid',
                'user',
            ),
        )));
    }

    private function bindFailure(string $name): ?int
    {
        $client = $this->buildClient('tcp');

        try {
            $client->bind(
                $name,
                self::PASSWORD,
            );
            $client->unbind();

            return null;
        } catch (BindException $e) {
            return $e->getCode();
        }
    }
}
