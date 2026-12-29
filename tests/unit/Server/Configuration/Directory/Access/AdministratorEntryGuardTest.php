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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorEntryGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorGroupMembers;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AdministratorEntryGuardTest extends TestCase
{
    private const ADMIN_DN = 'cn=admin,ou=staff,dc=foo,dc=bar';

    private const GROUP_DN = 'cn=admins,ou=groups,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const MEMBER_DN = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const PEOPLE_DN = 'ou=people,dc=foo,dc=bar';

    private const KIOSKS_DN = 'ou=kiosks,dc=foo,dc=bar';

    private const VACATED_DN = 'ou=vacated,dc=foo,dc=bar';

    private AdministratorEntryGuard $subject;

    protected function setUp(): void
    {
        $this->subject = self::guardOver(
            Entry::fromArray(
                ConfigDn::Access->value,
                [
                    'cn' => ['access'],
                    'freeDSxAccessAdministrator' => ['2.5.4.3=admin,ou=staff,dc=foo,dc=bar'],
                    'freeDSxAccessAdministratorGroup' => [self::GROUP_DN],
                ],
            ),
            Entry::fromArray(
                self::GROUP_DN,
                [
                    'objectClass' => ['groupOfNames'],
                    'member' => [
                        self::MEMBER_DN,
                        'cn=bob,' . self::VACATED_DN,
                    ],
                ],
            ),
            Entry::fromArray(self::PEOPLE_DN),
            Entry::fromArray(self::MEMBER_DN),
            Entry::fromArray(self::KIOSKS_DN),
            Entry::fromArray('cn=kiosk,' . self::KIOSKS_DN),
        );
    }

    public function test_only_an_administrator_can_delete_a_container_that_holds_one(): void
    {
        $this->subject->assertMayDelete(
            new Dn(self::PEOPLE_DN),
            self::contextOf(BindToken::fromDn(self::ADMIN_DN)),
        );

        $this->expectException(AccessDeniedException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertMayDelete(
            new Dn(self::PEOPLE_DN),
            self::contextOf(BindToken::fromDn(self::USER_DN)),
        );
    }

    #[DataProvider('containerMoveProvider')]
    public function test_only_an_administrator_can_move_a_container_from_or_to_a_name_that_holds_one(
        string $from,
        string $to,
    ): void {
        $this->subject->assertMayMove(
            new Dn($from),
            new Dn($to),
            self::contextOf(BindToken::fromDn(self::ADMIN_DN)),
        );

        $this->expectException(AccessDeniedException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertMayMove(
            new Dn($from),
            new Dn($to),
            self::contextOf(BindToken::fromDn(self::USER_DN)),
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function containerMoveProvider(): iterable
    {
        yield 'away with an administrator in it' => [
            self::PEOPLE_DN,
            'ou=elsewhere,dc=foo,dc=bar',
        ];
        yield 'to a name an administrator is still listed beneath' => [
            self::KIOSKS_DN,
            self::VACATED_DN,
        ];
    }

    public function test_a_refusal_names_the_rule_that_protects_administrators(): void
    {
        try {
            $this->subject->assertMayDelete(
                new Dn(self::PEOPLE_DN),
                self::contextOf(BindToken::fromDn(self::USER_DN)),
            );
            self::fail('The delete should have been refused.');
        } catch (AccessDeniedException $e) {
            self::assertSame(
                'built-in:administrator-entries',
                AccessDeniedException::ruleBehind($e),
            );
        }
    }

    public function test_an_entry_with_nothing_beneath_it_is_left_to_the_access_rules(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertMayMove(
            new Dn('cn=kiosk,' . self::KIOSKS_DN),
            new Dn(self::VACATED_DN),
            self::contextOf(BindToken::fromDn(self::USER_DN)),
        );
    }

    public function test_a_container_without_an_administrator_can_be_moved_and_deleted(): void
    {
        $this->expectNotToPerformAssertions();
        $context = self::contextOf(BindToken::fromDn(self::USER_DN));

        $this->subject->assertMayMove(
            new Dn(self::KIOSKS_DN),
            new Dn('ou=terminals,dc=foo,dc=bar'),
            $context,
        );
        $this->subject->assertMayDelete(
            new Dn(self::KIOSKS_DN),
            $context,
        );
    }

    #[DataProvider('heldDnProvider')]
    public function test_even_the_manager_cannot_delete_an_entry_the_settings_depend_on(string $dn): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        $this->expectExceptionMessage('"cn=access,cn=shared"');

        $this->subject->assertMayDelete(
            new Dn($dn),
            self::managerContext(),
        );
    }

    #[DataProvider('heldDnProvider')]
    public function test_even_the_manager_cannot_move_an_entry_the_settings_depend_on(string $dn): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertMayMove(
            new Dn($dn),
            new Dn('ou=elsewhere,dc=foo,dc=bar'),
            self::managerContext(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function heldDnProvider(): iterable
    {
        yield 'an administrator' => [self::ADMIN_DN];
        yield 'an administrator in another case' => ['CN=Admin, OU=Staff, DC=foo, DC=bar'];
        yield 'a group of administrators' => [self::GROUP_DN];
        yield 'the parent of an administrator' => ['ou=staff,dc=foo,dc=bar'];
        yield 'an entry further above' => ['dc=foo,dc=bar'];
    }

    #[DataProvider('takenDnProvider')]
    public function test_a_writer_who_is_no_administrator_cannot_add_an_entry_at_a_named_dn(string $dn): void
    {
        $this->expectException(AccessDeniedException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertMayAdd(
            new Dn($dn),
            self::contextOf(BindToken::fromDn(self::USER_DN)),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function takenDnProvider(): iterable
    {
        yield 'an administrator' => [self::ADMIN_DN];
        yield 'a group of administrators' => [self::GROUP_DN];
    }

    #[DataProvider('arrivalDnProvider')]
    public function test_a_writer_who_is_no_administrator_cannot_move_an_entry_to_a_named_dn_or_above_one(
        string $to,
    ): void {
        $this->expectException(AccessDeniedException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertMayMove(
            new Dn(self::USER_DN),
            new Dn($to),
            self::contextOf(BindToken::fromDn(self::USER_DN)),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function arrivalDnProvider(): iterable
    {
        yield 'an administrator' => [self::ADMIN_DN];
        yield 'the parent of an administrator' => ['ou=staff,dc=foo,dc=bar'];
    }

    #[DataProvider('administratorProvider')]
    public function test_an_administrator_can_put_an_entry_at_a_named_dn(TokenInterface $token): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertMayAdd(
            new Dn(self::GROUP_DN),
            self::contextOf($token),
        );
        $this->subject->assertMayMove(
            new Dn(self::USER_DN),
            new Dn(self::GROUP_DN),
            self::contextOf($token),
        );
    }

    /**
     * @return iterable<string, array{TokenInterface}>
     */
    public static function administratorProvider(): iterable
    {
        yield 'a configured administrator' => [BindToken::fromDn(self::ADMIN_DN)];
        yield 'the manager' => [self::managerToken()];
    }

    public function test_entries_the_settings_do_not_depend_on_can_be_written(): void
    {
        $this->expectNotToPerformAssertions();
        $context = self::contextOf(BindToken::fromDn(self::USER_DN));

        $this->subject->assertMayAdd(
            new Dn('ou=staff,dc=foo,dc=bar'),
            $context,
        );
        $this->subject->assertMayDelete(
            new Dn('cn=child,' . self::ADMIN_DN),
            $context,
        );
        $this->subject->assertMayMove(
            new Dn(self::USER_DN),
            new Dn('cn=renamed,dc=foo,dc=bar'),
            $context,
        );
    }

    public function test_a_rename_that_only_changes_the_case_of_a_named_dn_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertMayMove(
            new Dn(self::ADMIN_DN),
            new Dn('cn=Admin,ou=staff,dc=foo,dc=bar'),
            self::contextOf(BindToken::fromDn(self::USER_DN)),
        );
    }

    public function test_the_servers_own_writes_are_not_checked(): void
    {
        $this->expectNotToPerformAssertions();
        $context = WriteContext::system(
            BindToken::fromDn(self::USER_DN),
            new ControlBag(),
        );

        $this->subject->assertMayAdd(
            new Dn(self::ADMIN_DN),
            $context,
        );
        $this->subject->assertMayDelete(
            new Dn(self::ADMIN_DN),
            $context,
        );
        $this->subject->assertMayMove(
            new Dn(self::ADMIN_DN),
            new Dn(self::GROUP_DN),
            $context,
        );
    }

    public function test_nothing_is_refused_before_the_settings_are_stored(): void
    {
        $this->expectNotToPerformAssertions();

        self::guardOver()->assertMayDelete(
            new Dn(self::ADMIN_DN),
            self::managerContext(),
        );
    }

    public function test_settings_that_cannot_be_read_refuse_the_write_as_unavailable(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        self::guardOver(Entry::fromArray(
            ConfigDn::Access->value,
            [
                'cn' => ['access'],
                'freeDSxAccessAdministrator' => ['admin'],
            ],
        ))->assertMayDelete(
            new Dn(self::USER_DN),
            self::managerContext(),
        );
    }

    private static function guardOver(Entry ...$entries): AdministratorEntryGuard
    {
        $storage = EntryFixture::inMemoryStorage(...$entries);
        $schema = TestServerOptions::defaults()->getSchema();
        $spelling = new AttributeTypeSpelling($schema);

        return new AdministratorEntryGuard(
            $storage,
            new AccessSection(),
            $spelling,
            new WriterStanding(Subject::dn(self::ADMIN_DN)),
            new AdministratorGroupMembers(
                $storage,
                $schema,
                $spelling,
            ),
        );
    }

    private static function managerContext(): WriteContext
    {
        return self::contextOf(self::managerToken());
    }

    private static function managerToken(): ManagerToken
    {
        return ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value));
    }

    private static function contextOf(TokenInterface $token): WriteContext
    {
        return new WriteContext(
            $token,
            new ControlBag(),
        );
    }
}
