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
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * In-memory storage examines every candidate under the root, making the bind-name search's lookthrough visible.
 */
final class BindNameSearchLimitsSwooleTest extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    public function setUp(): void
    {
        $this->requireSwoole();
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_a_bind_by_name_searches_under_the_lookthrough_the_directory_reloads(): void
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
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::add(
                'uid',
                'user',
            ),
        )));
        $refusedCode = $this->bindByNameFailure();

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            'cn=limits,cn=config',
            Change::replace(
                'freeDSxLimitLookthrough',
                '0',
            ),
        )));
        $this->waitForServerOutput('Server configuration reloaded');

        self::assertSame(
            [ResultCode::ADMIN_LIMIT_EXCEEDED, null],
            [$refusedCode, $this->bindByNameFailure()],
        );
    }

    private function bindByNameFailure(): ?int
    {
        $client = $this->buildClient('tcp');

        try {
            $client->bind(
                'user',
                self::PASSWORD,
            );
            $client->unbind();

            return null;
        } catch (BindException $e) {
            return $e->getCode();
        }
    }
}
