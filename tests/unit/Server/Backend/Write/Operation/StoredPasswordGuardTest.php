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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPasswordGuard;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function str_repeat;

final class StoredPasswordGuardTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const PRE_HASHED = '{SSHA}c2FsdGVkaGFzaA==';

    private const OVER_THE_LIMITS = '{CRYPT}$6$rounds=2000000$saltsaltsalt$hash';

    private PasswordStorageService $passwordStorage;

    private StoredPasswordGuard $subject;

    protected function setUp(): void
    {
        $this->passwordStorage = $this->fromContainer(
            PasswordStorageService::class,
            options: TestServerOptions::cheaplyHashed(),
        );
        $this->subject = new StoredPasswordGuard(
            $this->passwordStorage,
            writer: new WriterStanding(Subject::dn(self::ADMIN_DN)),
        );
    }

    public function test_a_cleartext_password_from_any_writer_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith('secret'),
            [],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_pre_hashed_password_from_a_writer_who_is_not_an_administrator_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A pre-hashed "userPassword" value is accepted from administrators only.');

        $this->subject->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_pre_hashed_password_from_an_administrator_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_pre_hashed_password_from_the_manager_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [],
            new WriteContext(
                ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value)),
                new ControlBag(),
            ),
        );
    }

    public function test_a_pre_hashed_password_from_a_system_write_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [],
            WriteContext::system(
                $this->tokenFor(self::USER_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_a_pre_hashed_password_from_anyone_is_storable_when_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        (new StoredPasswordGuard(
            $this->passwordStorage,
            allowPreHashed: true,
        ))->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_pre_hashed_password_the_entry_already_held_is_kept_without_an_administrator(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [self::PRE_HASHED],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_pre_hashed_password_over_the_hash_limits_is_refused_even_from_a_system_write(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage(
            'A pre-hashed "userPassword" value asks for more work than the configured hash limits allow.',
        );

        $this->subject->assertStorable(
            $this->userWith(self::OVER_THE_LIMITS),
            [],
            WriteContext::system(
                $this->tokenFor(self::ADMIN_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_a_cleartext_password_at_the_length_limit_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(str_repeat(
                'a',
                512,
            )),
            [],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_cleartext_password_over_the_length_limit_is_refused_even_from_a_system_write(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage(
            'A cleartext "userPassword" value is longer than the configured hash limits allow.',
        );

        $this->subject->assertStorable(
            $this->userWith(str_repeat(
                'a',
                513,
            )),
            [],
            WriteContext::system(
                $this->tokenFor(self::ADMIN_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_a_cleartext_password_over_the_length_limit_the_entry_already_held_is_kept(): void
    {
        $this->expectNotToPerformAssertions();
        $held = str_repeat(
            'a',
            513,
        );

        $this->subject->assertStorable(
            $this->userWith($held),
            [$held],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_an_empty_cleartext_password_from_a_user_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A cleartext "userPassword" value is empty.');

        $this->subject->assertStorable(
            $this->userWith(''),
            [],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_an_empty_cleartext_password_from_an_administrator_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertStorable(
            $this->userWith(''),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_an_empty_cleartext_password_from_a_system_write_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(''),
            [],
            WriteContext::system(
                $this->tokenFor(self::ADMIN_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_an_empty_cleartext_password_the_entry_already_held_is_kept(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(''),
            [''],
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_pre_hashed_password_is_not_held_to_the_length_limit(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith('{SSHA}' . str_repeat(
                'a',
                600,
            )),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_more_password_values_than_allowed_are_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('The attribute "userPassword" holds more values than the 1 allowed.');

        $this->subject->assertStorable(
            $this->userWith(
                'first',
                'second',
            ),
            [],
            WriteContext::system(
                $this->tokenFor(self::ADMIN_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_password_values_held_under_an_option_count_toward_the_limit(): void
    {
        $entry = $this->userWith('first');
        $entry->add(new Attribute(
            'userPassword;x-other',
            'second',
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertStorable(
            $entry,
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_an_entry_already_over_the_limit_can_still_be_written(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            $this->userWith(
                'first',
                'second',
            ),
            [
                'first',
                'second',
            ],
            WriteContext::system(
                $this->tokenFor(self::USER_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_an_entry_already_over_the_limit_cannot_gain_another_value(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertStorable(
            $this->userWith(
                'first',
                'second',
                'third',
            ),
            [
                'first',
                'second',
            ],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_an_administrators_group_that_cannot_be_read_grants_nothing(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        (new StoredPasswordGuard(
            $this->passwordStorage,
            writer: new WriterStanding(Subject::group('cn=admins,dc=foo,dc=bar')),
        ))->assertStorable(
            $this->userWith(self::PRE_HASHED),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_raised_limit_allows_more_password_values(): void
    {
        $this->expectNotToPerformAssertions();

        (new StoredPasswordGuard(
            $this->passwordStorage,
            maxValues: 2,
        ))->assertStorable(
            $this->userWith(
                'first',
                'second',
            ),
            [],
            $this->contextFor(self::USER_DN),
        );
    }

    /**
     * @return array<string, array{Change}>
     */
    public static function preHashedChangeProvider(): array
    {
        return [
            'add' => [Change::add(
                'userPassword',
                self::PRE_HASHED,
            )],
            'replace' => [Change::replace(
                'userPassword',
                self::PRE_HASHED,
            )],
            'delete' => [Change::delete(
                'userPassword',
                self::PRE_HASHED,
            )],
            'delete under an option' => [Change::delete(
                'userPassword;x-old',
                self::PRE_HASHED,
            )],
            'a lower-case scheme' => [Change::delete(
                'userPassword',
                '{clear}secret',
            )],
        ];
    }

    #[DataProvider('preHashedChangeProvider')]
    public function test_a_modify_naming_a_pre_hashed_password_from_a_writer_who_is_not_an_administrator_is_refused(
        Change $change,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A pre-hashed "userPassword" value is accepted from administrators only.');

        $this->subject->assertNamesNoPreHashedValue(
            $this->modify(
                Change::add(
                    'userPassword',
                    'new-secret',
                ),
                $change,
            ),
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_modify_naming_a_pre_hashed_password_from_an_administrator_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertNamesNoPreHashedValue(
            $this->modify(Change::delete(
                'userPassword',
                self::PRE_HASHED,
            )),
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_modify_naming_a_pre_hashed_password_from_anyone_is_allowed_when_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        (new StoredPasswordGuard(
            $this->passwordStorage,
            allowPreHashed: true,
        ))->assertNamesNoPreHashedValue(
            $this->modify(Change::delete(
                'userPassword',
                self::PRE_HASHED,
            )),
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_modify_naming_only_cleartext_passwords_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertNamesNoPreHashedValue(
            $this->modify(
                Change::delete(
                    'userPassword',
                    'old-secret',
                ),
                Change::add(
                    'userPassword',
                    'new-secret',
                ),
            ),
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_pre_hashed_looking_value_of_another_attribute_is_not_judged(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertNamesNoPreHashedValue(
            $this->modify(Change::add(
                'description',
                self::PRE_HASHED,
            )),
            $this->contextFor(self::USER_DN),
        );
    }

    public function test_a_node_password_shorter_than_a_node_secret_is_refused_even_from_an_administrator(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password must be at least 32 characters.');

        $this->subject->assertStorable(
            self::nodeWith(str_repeat(
                'a',
                31,
            )),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_node_password_as_long_as_a_node_secret_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            self::nodeWith(str_repeat(
                'a',
                32,
            )),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_short_node_password_under_an_attribute_option_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionMessage('A node password must be at least 32 characters.');

        $this->subject->assertStorable(
            new Entry(
                self::nodeDn(),
                new Attribute(
                    'userPassword;binary',
                    'a-node-secret',
                ),
            ),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_pre_hashed_node_password_is_refused_even_from_an_administrator(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password cannot be supplied pre-hashed.');

        $this->subject->assertStorable(
            self::nodeWith(self::PRE_HASHED),
            [],
            $this->contextFor(self::ADMIN_DN),
        );
    }

    public function test_a_pre_hashed_node_password_from_a_system_write_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionMessage('A node password cannot be supplied pre-hashed.');

        $this->subject->assertStorable(
            self::nodeWith(self::PRE_HASHED),
            [],
            WriteContext::system(
                $this->tokenFor(self::ADMIN_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_a_node_password_the_server_hashed_itself_is_storable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertStorable(
            self::nodeWith(self::PRE_HASHED),
            [],
            WriteContext::passwordChange(
                $this->tokenFor(self::ADMIN_DN),
                new ControlBag(),
            ),
        );
    }

    public function test_a_modify_naming_a_node_password_the_node_holds_is_left_to_the_stored_value_check(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertNamesNoPreHashedValue(
            new UpdateCommand(
                self::nodeDn(),
                [Change::delete(
                    'userPassword',
                    self::PRE_HASHED,
                )],
            ),
            $this->contextFor(self::ADMIN_DN),
        );
    }

    private static function nodeDn(): Dn
    {
        return new Dn('cn=edge1,' . ConfigDn::Nodes->value);
    }

    private static function nodeWith(string $password): Entry
    {
        return new Entry(
            self::nodeDn(),
            new Attribute(
                'cn',
                'edge1',
            ),
            new Attribute(
                'userPassword',
                $password,
            ),
        );
    }

    private function modify(Change ...$changes): UpdateCommand
    {
        return new UpdateCommand(
            new Dn(self::USER_DN),
            $changes,
        );
    }

    private function userWith(string ...$passwords): Entry
    {
        return new Entry(
            new Dn(self::USER_DN),
            new Attribute('cn', 'user'),
            new Attribute('userPassword', ...$passwords),
        );
    }

    private function contextFor(string $dn): WriteContext
    {
        return new WriteContext(
            $this->tokenFor($dn),
            new ControlBag(),
        );
    }

    private function tokenFor(string $dn): TokenInterface
    {
        return new BindToken(AuthzId::fromDn(new Dn($dn)));
    }
}
