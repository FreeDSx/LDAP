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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * The manager passes every access rule; only the reserved-context guard keeps its writes out of cn=config, except a
 * modify of the search limits.
 */
final class ConfigContextWriteServerTest extends ServerTestCase
{
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            ['--manager'],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_the_manager_is_refused_a_password_below_the_minimum_hash_cost(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Manager->value,
            Change::replace(
                'userPassword',
                '{SSHA}x4YEGdfI4i0qROaY3NTHCmwSJY5zYWx0',
            ),
        )));
    }

    #[DataProvider('configWriteProvider')]
    public function test_the_manager_is_refused_a_write_into_the_configuration_tree(RequestInterface $request): void
    {
        try {
            $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive($request));
            self::fail('A write into the configuration tree should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function configWriteProvider(): iterable
    {
        yield 'add' => [
            Operations::add(Entry::fromArray(
                'cn=extra,cn=config',
                [
                    'objectClass' => ['applicationProcess'],
                    'cn' => ['extra'],
                ],
            )),
        ];
        yield 'modify' => [
            Operations::modify(
                'cn=shared,cn=config',
                Change::replace(
                    'description',
                    'changed',
                ),
            ),
        ];
        yield 'delete' => [
            Operations::delete('cn=shared,cn=config'),
        ];
        yield 'delete the search limits' => [
            Operations::delete('cn=limits,cn=shared,cn=config'),
        ];
        yield 'rename the search limits' => [
            Operations::rename(
                'cn=limits,cn=shared,cn=config',
                'cn=caps',
            ),
        ];
        yield 'add beneath the search limits' => [
            Operations::add(Entry::fromArray(
                'cn=extra,cn=limits,cn=shared,cn=config',
                [
                    'objectClass' => ['applicationProcess'],
                    'cn' => ['extra'],
                ],
            )),
        ];
    }
}
