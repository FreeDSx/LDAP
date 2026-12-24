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
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * Assigns a policy the manager keeps in the shared configuration to a user, which only an administrator may do.
 */
abstract class SharedPolicyAssignmentTestCase extends ServerTestCase
{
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
        $this->managerResult(Operations::add(Entry::fromArray(
            self::STAFF_DN,
            [
                'objectClass' => ['freeDSxServerConfig', 'pwdPolicy'],
                'cn' => ['staff'],
                'pwdAttribute' => ['userPassword'],
                'pwdLockout' => ['TRUE'],
                'pwdMaxFailure' => ['1'],
            ],
        )));
    }

    public function test_an_administrator_who_cannot_read_a_shared_policy_holds_a_user_to_it(): void
    {
        $read = self::resultOf(fn() => $this->asAdmin(
            static fn(LdapClient $admin) => $admin->readOrFail(self::STAFF_DN),
        ));
        $assigned = $this->adminResult(self::assign(self::STAFF_DN));
        $this->bindResult('wrong');

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            [
                $read,
                $assigned,
                $this->bindResult('12345'),
            ],
        );
    }

    #[DataProvider('refusedAssignmentProvider')]
    public function test_a_server_owned_entry_other_than_a_shared_policy_cannot_be_assigned(string $dn): void
    {
        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $this->adminResult(self::assign($dn)),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function refusedAssignmentProvider(): iterable
    {
        yield 'the policies container' => [ConfigDn::PasswordPolicies->value];
        yield 'a system policy' => [ConfigDn::ManagerPolicy->value];
    }

    public function test_a_user_cannot_assign_itself_a_shared_policy(): void
    {
        $user = $this->ldapClient();
        $user->bind(
            self::USER_DN,
            '12345',
        );

        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            self::resultOf(static fn() => $user->sendAndReceive(self::assign(self::STAFF_DN))),
        );
    }

    #[DataProvider('deleteControlProvider')]
    public function test_an_assigned_policy_can_be_deleted_only_once_the_users_a_search_finds_are_unassigned(
        bool $wholeTree,
    ): void {
        $controls = $wholeTree
            ? [Controls::subtreeDelete()]
            : [];
        $delete = Operations::delete(self::STAFF_DN);
        $this->adminResult(self::assign(self::STAFF_DN));

        $whileAssigned = $this->managerResult(
            $delete,
            ...$controls,
        );
        $found = $this->asAdmin(static fn(LdapClient $admin): array => $admin->search(
            Operations::search(Filters::equal(
                'freeDSxPasswordPolicy',
                self::STAFF_DN,
            ))->base('dc=foo,dc=bar'),
        )->toArray());
        $this->adminResult(Operations::modify(
            self::USER_DN,
            Change::reset('freeDSxPasswordPolicy'),
        ));

        self::assertSame(
            [
                ResultCode::UNWILLING_TO_PERFORM,
                [self::USER_DN],
                ResultCode::SUCCESS,
            ],
            [
                $whileAssigned,
                array_map(
                    static fn(Entry $entry): string => $entry->getDn()->toString(),
                    $found,
                ),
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

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    protected static function assign(string $policy): RequestInterface
    {
        return Operations::modify(
            self::USER_DN,
            Change::replace(
                'freeDSxPasswordPolicy',
                $policy,
            ),
        );
    }

    protected function adminResult(RequestInterface $request): int
    {
        return self::resultOf(fn() => $this->asAdmin(
            static fn(LdapClient $admin) => $admin->sendAndReceive($request),
        ));
    }

    private function bindResult(string $password): int
    {
        return self::resultOf(fn() => $this->buildClient('tcp')->bind(
            self::USER_DN,
            $password,
        ));
    }

    private function managerResult(
        RequestInterface $request,
        Control ...$controls,
    ): int {
        return self::resultOf(fn() => $this->asManager(
            static fn(LdapClient $manager) => $manager->sendAndReceive(
                $request,
                ...$controls,
            ),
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
        } catch (BindException|OperationException $e) {
            return $e->getCode();
        }
    }
}
