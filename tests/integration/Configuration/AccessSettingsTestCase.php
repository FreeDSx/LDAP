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

use Closure;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Seed\BackendSeedGrants;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

/**
 * Serves the administrators from cn=access,cn=shared, where the manager changes them for open connections too.
 */
abstract class AccessSettingsTestCase extends ServerTestCase
{
    private const ACCESS_DN = ConfigDn::Access->value;

    private const ADMINISTRATOR = 'freeDSxAccessAdministrator';

    private const ADMINISTRATOR_GROUP = 'freeDSxAccessAdministratorGroup';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const ALICE_DN = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const GROUP_DN = 'cn=admins,dc=foo,dc=bar';

    private const UNUSED_DN = 'cn=unused,dc=foo,dc=bar';

    private const FOLLOW_SECONDS = 15.0;

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();

        $this->startServer();
    }

    public function test_the_first_start_stores_the_configured_administrators(): void
    {
        $entry = $this->asManager(static fn(LdapClient $manager) => $manager->read(self::ACCESS_DN));

        self::assertSame(
            [null, [self::GROUP_DN]],
            [
                $entry?->get(self::ADMINISTRATOR)?->getValues(),
                $entry?->get(self::ADMINISTRATOR_GROUP)?->getValues(),
            ],
        );
    }

    public function test_changed_administrators_apply_to_connections_already_open(): void
    {
        $user = $this->openConnection(self::USER_DN);
        $admin = $this->openConnection(self::ADMIN_DN);
        $before = [
            self::resetResult($user),
            self::resetResult($admin),
        ];

        $this->changeAccess(
            Change::reset(self::ADMINISTRATOR_GROUP),
            Change::add(
                self::ADMINISTRATOR,
                self::USER_DN,
            ),
        );

        self::assertSame(
            [
                [ResultCode::INSUFFICIENT_ACCESS_RIGHTS, ResultCode::SUCCESS],
                [ResultCode::SUCCESS, ResultCode::INSUFFICIENT_ACCESS_RIGHTS],
            ],
            [
                $before,
                [
                    self::resetResultOnceChanged(
                        $user,
                        $before[0],
                    ),
                    self::resetResultOnceChanged(
                        $admin,
                        $before[1],
                    ),
                ],
            ],
        );
    }

    public function test_changed_administrators_apply_even_while_the_config_reloader_fails(): void
    {
        $flagFile = FlagFile::create('invalid');

        try {
            $this->startServer('--reload-flag-file=' . $flagFile->path);
            $admin = $this->openConnection(self::ADMIN_DN);
            $before = self::resetResult($admin);

            $this->changeAccess(Change::reset(self::ADMINISTRATOR_GROUP));
            $after = self::resetResultOnceChanged(
                $admin,
                $before,
            );
        } finally {
            $flagFile->remove();
        }

        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                'dn:' . self::ADMIN_DN,
            ],
            [
                $before,
                $after,
                self::resetResult($this->openConnection(self::ADMIN_DN)),
                $admin->whoami(),
            ],
        );
    }

    public function test_the_manager_can_replace_a_missing_group_that_a_search_limit_rule_depends_on(): void
    {
        $this->startServer('--administrators-lookthrough=100');
        $admin = $this->openConnection(self::ADMIN_DN);
        $before = self::resetResult($admin);

        $this->changeAccess(Change::replace(
            self::ADMINISTRATOR_GROUP,
            'cn=missing,dc=foo,dc=bar',
        ));
        $whileMissing = self::resetResultOnceChanged(
            $admin,
            $before,
        );
        $this->changeAccess(Change::replace(
            self::ADMINISTRATOR_GROUP,
            self::GROUP_DN,
        ));

        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
            ],
            [
                $before,
                $whileMissing,
                self::resetResultOnceChanged(
                    $admin,
                    $whileMissing,
                ),
            ],
        );
    }

    #[DataProvider('refusedDnProvider')]
    public function test_an_administrator_the_directory_may_not_name_is_refused_and_changes_nothing(
        string $attribute,
        string $dn,
        int $expectedCode,
    ): void {
        $refusedCode = self::resultOf(fn() => $this->changeAccess(Change::add(
            $attribute,
            $dn,
        )));

        self::assertSame(
            [$expectedCode, ResultCode::SUCCESS],
            [
                $refusedCode,
                self::resetResult($this->openConnection(self::ADMIN_DN)),
            ],
        );
    }

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function refusedDnProvider(): iterable
    {
        yield 'a node' => [
            self::ADMINISTRATOR,
            'cn=edge1,' . ConfigDn::Nodes->value,
            ResultCode::CONSTRAINT_VIOLATION,
        ];
        yield 'the manager' => [
            self::ADMINISTRATOR,
            ConfigDn::Manager->value,
            ResultCode::CONSTRAINT_VIOLATION,
        ];
        yield 'the shared configuration as a group' => [
            self::ADMINISTRATOR_GROUP,
            ConfigDn::Shared->value,
            ResultCode::CONSTRAINT_VIOLATION,
        ];
        yield 'a value that is no DN' => [
            self::ADMINISTRATOR,
            'admin',
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
        ];
    }

    public function test_an_administrator_can_neither_read_nor_change_who_the_administrators_are(): void
    {
        $admin = $this->openConnection(self::ADMIN_DN);

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                self::resultOf(static fn() => $admin->readOrFail(self::ACCESS_DN)),
                self::resultOf(static fn() => $admin->sendAndReceive(Operations::modify(
                    self::ACCESS_DN,
                    Change::add(
                        self::ADMINISTRATOR,
                        self::USER_DN,
                    ),
                ))),
            ],
        );
    }

    /**
     * @param Closure(LdapClient): mixed $vacate
     */
    #[DataProvider('vacatingWriteProvider')]
    public function test_an_administrators_entry_stays_where_it_is_until_the_settings_no_longer_name_it(
        Closure $vacate,
    ): void {
        $this->changeAccess(Change::add(
            self::ADMINISTRATOR,
            self::ALICE_DN,
        ));
        $whileNamed = self::resultOf(fn() => $this->asManager($vacate));
        $kept = $this->asManager(static fn(LdapClient $manager) => $manager->read(self::ALICE_DN));

        $this->changeAccess(Change::reset(self::ADMINISTRATOR));

        self::assertSame(
            [
                ResultCode::UNWILLING_TO_PERFORM,
                self::ALICE_DN,
                ResultCode::SUCCESS,
            ],
            [
                $whileNamed,
                $kept?->getDn()->toString(),
                self::resultOf(fn() => $this->asManager($vacate)),
            ],
        );
    }

    /**
     * @return iterable<string, array{Closure(LdapClient): mixed}>
     */
    public static function vacatingWriteProvider(): iterable
    {
        yield 'a delete' => [static fn(LdapClient $client) => $client->delete(self::ALICE_DN)];
        yield 'a delete of the subtree it is in' => [static fn(LdapClient $client) => $client->delete(
            'ou=people,dc=foo,dc=bar',
            Controls::subtreeDelete(),
        )];
        yield 'a rename' => [static fn(LdapClient $client) => $client->rename(
            self::ALICE_DN,
            'cn=renamed',
        )];
        yield 'a rename of the entry above it' => [static fn(LdapClient $client) => $client->rename(
            'ou=people,dc=foo,dc=bar',
            'ou=staff',
        )];
    }

    /**
     * @param Closure(LdapClient): mixed $take
     */
    #[DataProvider('takingWriteProvider')]
    public function test_an_account_that_is_no_administrator_cannot_take_an_administrators_dn(
        string $account,
        Closure $take,
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(self::person(
            $account,
            '12345',
        )));
        $this->changeAccess(Change::add(
            self::ADMINISTRATOR,
            self::UNUSED_DN,
        ));
        $client = $this->openConnection($account);
        $whileNamed = self::resultOf(static fn() => $take($client));

        $this->changeAccess(Change::reset(self::ADMINISTRATOR));

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
            ],
            [
                $whileNamed,
                self::resultOnceChanged(
                    static fn() => $take($client),
                    $whileNamed,
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{string, Closure(LdapClient): mixed}>
     */
    public static function takingWriteProvider(): iterable
    {
        yield 'an add' => [
            BackendSeedGrants::ADDER_DN,
            static fn(LdapClient $client) => $client->create(self::person(self::UNUSED_DN)),
        ];
        yield 'a rename' => [
            BackendSeedGrants::MOVER_DN,
            static fn(LdapClient $client) => $client->rename(
                BackendSeedGrants::MOVER_DN,
                'cn=unused',
            ),
        ];
    }

    public function test_an_administrator_can_add_an_entry_the_settings_already_name(): void
    {
        $this->changeAccess(Change::add(
            self::ADMINISTRATOR,
            self::UNUSED_DN,
        ));
        $admin = $this->openConnection(self::ADMIN_DN);

        self::assertSame(
            ResultCode::SUCCESS,
            self::resultOf(static fn() => $admin->create(self::person(self::UNUSED_DN))),
        );
    }

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    private function startServer(string ...$extraArgs): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--manager',
                ...array_values($extraArgs),
            ],
        );
    }

    private static function person(
        string $dn,
        string ...$passwords,
    ): Entry {
        $name = (new Dn($dn))->getRdn()->getValue();

        return Entry::fromArray(
            $dn,
            [
                'objectClass' => ['person'],
                'cn' => [$name],
                'sn' => [$name],
                ...($passwords === [] ? [] : ['userPassword' => array_values($passwords)]),
            ],
        );
    }

    private function openConnection(string $dn): LdapClient
    {
        $client = $this->buildClient('tcp');
        $client->bind(
            $dn,
            '12345',
        );

        return $client;
    }

    private function changeAccess(Change ...$changes): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::ACCESS_DN,
            ...$changes,
        )));
    }

    /**
     * The result code for resetting another account's password, which only an administrator may do.
     */
    private static function resetResult(LdapClient $client): int
    {
        return self::resultOf(static fn() => self::resetPassword($client));
    }

    private static function resetPassword(LdapClient $client): void
    {
        $client->sendAndReceive(new PasswordModifyRequest(
            self::ALICE_DN,
            null,
            'a-reset-password',
        ));
    }

    private static function resetResultOnceChanged(
        LdapClient $client,
        int $before,
    ): int {
        return self::resultOnceChanged(
            static fn() => self::resetPassword($client),
            $before,
        );
    }

    /**
     * Retries until the result differs, since an open connection follows a change only after the modify is answered.
     *
     * @param callable(): mixed $work
     */
    private static function resultOnceChanged(
        callable $work,
        int $before,
    ): int {
        $deadline = microtime(true) + self::FOLLOW_SECONDS;

        do {
            $result = self::resultOf($work);

            if ($result !== $before) {
                return $result;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $result;
    }

    /**
     * @param callable(): mixed $work
     */
    private static function resultOf(callable $work): int
    {
        try {
            $work();

            return ResultCode::SUCCESS;
        } catch (OperationException $e) {
            return $e->getCode();
        }
    }
}
