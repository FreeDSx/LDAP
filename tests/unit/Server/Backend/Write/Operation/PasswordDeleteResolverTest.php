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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordDeleteResolver;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\CountingPasswordStorageService;

use function str_repeat;

final class PasswordDeleteResolverTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private PasswordStorageService $passwordStorage;

    private PasswordDeleteResolver $subject;

    protected function setUp(): void
    {
        $this->passwordStorage = $this->serviceFor(PasswordStorage::ssha());
        $this->subject = new PasswordDeleteResolver($this->passwordStorage);
    }

    /**
     * @return array<string, array{PasswordStorage}>
     */
    public static function storageProvider(): array
    {
        return [
            'bcrypt' => [PasswordStorage::bcrypt(4)],
            'ssha' => [PasswordStorage::ssha()],
            'cleartext' => [PasswordStorage::clear()],
        ];
    }

    #[DataProvider('storageProvider')]
    public function test_a_self_delete_names_the_stored_value_its_cleartext_verifies(PasswordStorage $storage): void
    {
        $stored = $this->serviceFor($storage)->encode('old-secret');

        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'old-secret',
            )),
            [$stored],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$stored],
            $resolved->command->changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_a_delete_on_another_entry_is_left_as_sent(): void
    {
        $command = $this->modify(Change::delete(
            'userPassword',
            'old-secret',
        ));

        $resolved = $this->subject->resolve(
            $command,
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::ADMIN_DN),
        );

        self::assertSame(
            $command,
            $resolved->command,
        );
        self::assertFalse($resolved->refusedGuessAt(0));
    }

    public function test_a_delete_under_an_option_is_left_as_sent_without_a_check(): void
    {
        $command = $this->modify(Change::delete(
            'userPassword;x-a',
            'old-secret',
        ));

        $resolved = $this->subject->resolve(
            $command,
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command,
            $resolved->command,
        );
        self::assertFalse($resolved->refusedGuessAt(0));
    }

    public function test_a_stored_value_named_exactly_is_kept_beside_a_cleartext_that_resolves(): void
    {
        $first = $this->passwordStorage->encode('a-secret');
        $second = $this->passwordStorage->encode('b-secret');

        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                $first,
                'b-secret',
            )),
            [$first, $second],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$first, $second],
            $resolved->command->changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_a_cleartext_names_only_the_stored_value_it_verifies(): void
    {
        $first = $this->passwordStorage->encode('a-secret');

        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'a-secret',
            )),
            [$first, $this->passwordStorage->encode('b-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$first],
            $resolved->command->changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_every_value_is_verified_before_a_refused_guess_is_marked(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());
        $command = $this->modify(Change::delete(
            'userPassword',
            'wrong-secret',
            'a-secret',
        ));

        $resolved = (new PasswordDeleteResolver($passwordStorage))->resolve(
            $command,
            [$passwordStorage->encode('a-secret'), $passwordStorage->encode('b-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command->changes,
            $resolved->command->changes,
        );
        self::assertTrue($resolved->refusedGuessAt(0));
        self::assertSame(
            4,
            $passwordStorage->verifications(),
        );
    }

    public function test_more_values_than_stored_passwords_are_left_as_sent_without_a_check(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::bcrypt(4));
        $password = str_repeat(
            'p',
            72,
        );
        $command = $this->modify(Change::delete(
            'userPassword',
            $password . '-one',
            $password . '-two',
        ));

        $resolved = (new PasswordDeleteResolver($passwordStorage))->resolve(
            $command,
            [$passwordStorage->encode($password)],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command,
            $resolved->command,
        );
        self::assertFalse($resolved->refusedGuessAt(0));
        self::assertSame(
            0,
            $passwordStorage->verifications(),
        );
    }

    public function test_a_delete_after_a_value_the_modify_sets_is_left_as_sent(): void
    {
        $resolved = $this->subject->resolve(
            $this->modify(
                Change::add(
                    'userPassword',
                    'new-secret',
                ),
                Change::delete(
                    'userPassword',
                    'old-secret',
                ),
            ),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            ['old-secret'],
            $resolved->command->changes[1]->getAttribute()->getValues(),
        );
    }

    public function test_a_value_naming_nothing_leaves_its_change_and_every_later_delete_as_sent(): void
    {
        $command = $this->modify(
            Change::delete(
                'userPassword',
                'wrong-secret',
            ),
            Change::delete(
                'userPassword',
                'old-secret',
            ),
        );

        $resolved = $this->subject->resolve(
            $command,
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command->changes,
            $resolved->command->changes,
        );
    }

    public function test_the_change_holding_the_first_value_naming_nothing_is_marked_as_a_refused_guess(): void
    {
        $resolved = $this->subject->resolve(
            $this->modify(
                Change::delete(
                    'userPassword',
                    'old-secret',
                ),
                Change::delete(
                    'userPassword',
                    'wrong-secret',
                ),
            ),
            [$this->passwordStorage->encode('old-secret'), $this->passwordStorage->encode('b-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [false, true],
            [$resolved->refusedGuessAt(0), $resolved->refusedGuessAt(1)],
        );
    }

    public function test_the_deletes_ahead_of_a_refused_guess_are_resolved(): void
    {
        $stored = $this->passwordStorage->encode('old-secret');
        $guess = Change::delete(
            'userPassword',
            'wrong-secret',
        );

        $resolved = $this->subject->resolve(
            $this->modify(
                Change::delete(
                    'userPassword',
                    'old-secret',
                ),
                $guess,
            ),
            [$stored, $this->passwordStorage->encode('b-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$stored],
            $resolved->command->changes[0]->getAttribute()->getValues(),
        );
        self::assertSame(
            $guess,
            $resolved->command->changes[1],
        );
    }

    public function test_a_delete_every_value_of_which_resolves_marks_no_refused_guess(): void
    {
        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'old-secret',
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertFalse($resolved->refusedGuessAt(0));
    }

    public function test_the_other_changes_keep_their_place_and_the_sent_change_its_values(): void
    {
        $mail = Change::replace(
            'mail',
            'user@foo.bar',
        );
        $delete = Change::delete(
            'userPassword',
            'old-secret',
        );
        $add = Change::add(
            'userPassword',
            'new-secret',
        );
        $stored = $this->passwordStorage->encode('old-secret');

        $resolved = $this->subject->resolve(
            $this->modify(
                $mail,
                $delete,
                $add,
            ),
            [$stored],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$mail, $add],
            [$resolved->command->changes[0], $resolved->command->changes[2]],
        );
        self::assertSame(
            [$stored],
            $resolved->command->changes[1]->getAttribute()->getValues(),
        );
        self::assertSame(
            ['old-secret'],
            $delete->getAttribute()->getValues(),
        );
    }

    private function modify(Change ...$changes): UpdateCommand
    {
        return new UpdateCommand(
            new Dn(self::USER_DN),
            $changes,
        );
    }

    private function contextOf(string $dn): WriteContext
    {
        return new WriteContext(
            BindToken::fromDn($dn),
            new ControlBag(),
        );
    }

    private function serviceFor(PasswordStorage $storage): PasswordStorageService
    {
        return new PasswordStorageService(
            $storage,
            new HashCostCeiling(
                new PasswordHashLimits(),
                $storage,
            ),
        );
    }
}
