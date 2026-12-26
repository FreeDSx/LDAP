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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

use function str_repeat;

/**
 * Serves the default password policy from the shared configuration, where the manager changes it.
 */
abstract class DefaultPasswordPolicyTestCase extends ServerTestCase
{
    private const DEFAULT_DN = ConfigDn::DefaultPasswordPolicy->value;

    private const STAFF_DN = 'cn=staff,' . ConfigDn::PasswordPolicies->value;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--password-policy=standard',
                '--manager',
            ],
        );
    }

    public function test_the_standard_policy_takes_a_password_of_twelve_characters_and_no_shorter(): void
    {
        $user = $this->userClient();

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, ResultCode::SUCCESS],
            [
                $this->passwordChangeResult(
                    $user,
                    11,
                ),
                $this->passwordChangeResult(
                    $user,
                    12,
                ),
            ],
        );
    }

    public function test_a_changed_default_applies_to_a_connection_already_open(): void
    {
        $user = $this->userClient();
        $before = $this->passwordChangeResult(
            $user,
            8,
        );

        $this->writeAsManager(Operations::modify(
            self::DEFAULT_DN,
            Change::replace(
                'pwdMinLength',
                '8',
            ),
        ));

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, ResultCode::SUCCESS],
            [
                $before,
                $this->passwordChangeResult(
                    $user,
                    8,
                ),
            ],
        );
    }

    public function test_another_policy_named_the_default_applies_to_a_connection_already_open(): void
    {
        $user = $this->userClient();
        $before = $this->passwordChangeResult(
            $user,
            6,
        );

        $this->writeAsManager(Operations::add(self::staffPolicy()));
        $this->writeAsManager(self::nameDefault(self::STAFF_DN));

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, ResultCode::SUCCESS],
            [
                $before,
                $this->passwordChangeResult(
                    $user,
                    6,
                ),
            ],
        );
    }

    public function test_no_policy_applies_once_the_manager_names_no_default(): void
    {
        $user = $this->userClient();

        $this->writeAsManager(self::nameDefault());

        self::assertSame(
            ResultCode::SUCCESS,
            $this->passwordChangeResult(
                $user,
                3,
            ),
        );
    }

    #[DataProvider('deleteControlProvider')]
    public function test_only_a_policy_that_is_not_the_default_can_be_deleted(bool $wholeTree): void
    {
        $controls = $wholeTree
            ? [Controls::subtreeDelete()]
            : [];
        $delete = Operations::delete(self::DEFAULT_DN);
        $this->writeAsManager(Operations::add(self::staffPolicy()));

        $whileDefault = $this->managerResult(
            $delete,
            ...$controls,
        );
        $this->writeAsManager(self::nameDefault(self::STAFF_DN));

        self::assertSame(
            [ResultCode::UNWILLING_TO_PERFORM, ResultCode::SUCCESS],
            [
                $whileDefault,
                $this->managerResult(
                    $delete,
                    ...$controls,
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function deleteControlProvider(): iterable
    {
        yield 'a plain delete' => [false];
        yield 'a tree delete' => [true];
    }

    #[DataProvider('refusedDefaultProvider')]
    public function test_an_entry_that_is_not_a_stored_shared_policy_cannot_be_named_the_default(string $dn): void
    {
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $this->managerResult(self::nameDefault($dn)),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function refusedDefaultProvider(): iterable
    {
        yield 'a shared policy that is not stored' => [self::STAFF_DN];
        yield 'an entry elsewhere' => [self::USER_DN];
        yield 'the container' => [ConfigDn::PasswordPolicies->value];
    }

    public function test_a_shared_policy_cannot_be_renamed(): void
    {
        $this->writeAsManager(Operations::add(self::staffPolicy()));

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $this->managerResult(Operations::rename(
                self::STAFF_DN,
                'cn=people',
            )),
        );
    }

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    private static function staffPolicy(): Entry
    {
        return Entry::fromArray(
            self::STAFF_DN,
            [
                'objectClass' => ['freeDSxServerConfig', 'pwdPolicy'],
                'cn' => ['staff'],
                'pwdAttribute' => ['userPassword'],
                'pwdCheckQuality' => ['1'],
                'pwdMinLength' => ['6'],
            ],
        );
    }

    private static function nameDefault(string ...$dn): RequestInterface
    {
        return Operations::modify(
            ConfigDn::Password->value,
            Change::replace(
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
                ...$dn,
            ),
        );
    }

    private function userClient(): LdapClient
    {
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            '12345',
        );

        return $client;
    }

    private function passwordChangeResult(
        LdapClient $user,
        int $length,
    ): int {
        return self::resultOf(static fn() => $user->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                'userPassword',
                str_repeat(
                    'x',
                    $length,
                ),
            ),
        )));
    }

    private function managerResult(
        RequestInterface $request,
        Control ...$controls,
    ): int {
        return self::resultOf(fn() => $this->writeAsManager(
            $request,
            ...$controls,
        ));
    }

    private function writeAsManager(
        RequestInterface $request,
        Control ...$controls,
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(
            $request,
            ...$controls,
        ));
    }

    /**
     * The result code the work is answered with, success when it throws nothing.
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
