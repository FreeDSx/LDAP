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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Write\AccountLockWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class AccountLockWriteHandlerTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private ?WriteRequestInterface $dispatched = null;

    private ?WriteContext $dispatchedContext = null;

    private AccountLockWriteHandler $subject;

    protected function setUp(): void
    {
        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes->method('handle')
            ->willReturnCallback(function (
                WriteRequestInterface $request,
                WriteContext $context,
            ): void {
                $this->dispatched = $request;
                $this->dispatchedContext = $context;
            });

        $this->subject = new AccountLockWriteHandler(
            $writes,
            SchemaResource::Core->load()->merge(SchemaResource::PasswordPolicy->load()),
            FrozenClock::fromString('2026-05-20T12:00:00.250000Z'),
            new AccountChangeReporter(new EventLogger(
                new RecordingLogger(),
                EventLogPolicy::all(),
            )),
        );
    }

    #[DataProvider('lockNameProvider')]
    public function test_deleting_the_lock_clears_the_failures_and_stamps_the_unlock(string $lock): void
    {
        $this->subject->handle(
            $this->update(Change::reset($lock)),
            $this->context(),
        );

        self::assertEquals(
            $this->unlockChanges(),
            $this->dispatchedUpdate()->systemChanges,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function lockNameProvider(): iterable
    {
        yield 'its name' => ['pwdAccountLockedTime'];
        yield 'its name with an empty option' => ['pwdAccountLockedTime;'];
    }

    public function test_deleting_the_lock_by_its_oid_clears_the_failures_and_stamps_the_unlock(): void
    {
        $this->subject->handle(
            $this->update(Change::reset('1.3.6.1.4.1.42.2.27.8.1.17')),
            $this->context(),
        );

        self::assertEquals(
            $this->unlockChanges(),
            $this->dispatchedUpdate()->systemChanges,
        );
    }

    public function test_replacing_the_lock_with_nothing_clears_the_failures_and_stamps_the_unlock(): void
    {
        $this->subject->handle(
            $this->update(Change::replace('pwdAccountLockedTime')),
            $this->context(),
        );

        self::assertEquals(
            $this->unlockChanges(),
            $this->dispatchedUpdate()->systemChanges,
        );
    }

    public function test_deleting_the_lock_by_its_value_clears_the_failures_and_stamps_the_unlock(): void
    {
        $this->subject->handle(
            $this->update(Change::delete(
                'pwdAccountLockedTime',
                '20260520115900Z',
            )),
            $this->context(),
        );

        self::assertEquals(
            $this->unlockChanges(),
            $this->dispatchedUpdate()->systemChanges,
        );
    }

    #[DataProvider('taggedLockChangeProvider')]
    public function test_a_tagged_lock_is_refused(Change $change): void
    {
        try {
            $this->subject->handle(
                $this->update($change),
                $this->context(),
            );
            self::fail('A tagged lock should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertNull($this->dispatched);
    }

    /**
     * @return iterable<string, array{Change}>
     */
    public static function taggedLockChangeProvider(): iterable
    {
        yield 'adding' => [Change::add(
            'pwdAccountLockedTime;x-tag',
            '000001010000Z',
        )];
        yield 'replacing' => [Change::replace(
            'pwdAccountLockedTime;x-tag',
            '000001010000Z',
        )];
    }

    #[DataProvider('taggedLockRemovalProvider')]
    public function test_removing_a_tagged_value_is_passed_on_as_it_is(Change $change): void
    {
        $update = new UpdateCommand(
            new Dn(self::USER_DN),
            [$change],
            [Change::reset('pwdAccountLockedTime')],
        );

        $this->subject->handle(
            $update,
            $this->context(),
        );

        self::assertSame(
            $update,
            $this->dispatched,
        );
    }

    /**
     * @return iterable<string, array{Change}>
     */
    public static function taggedLockRemovalProvider(): iterable
    {
        yield 'deleting' => [Change::reset('pwdAccountLockedTime;x-tag')];
        yield 'deleting a value' => [Change::delete(
            'pwdAccountLockedTime;x-tag',
            '000001010000Z',
        )];
        yield 'replacing with nothing' => [Change::replace('pwdAccountLockedTime;x-tag')];
    }

    public function test_an_add_carrying_a_tagged_lock_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->handle(
            new AddCommand(Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'user',
                    'sn' => 'User',
                    'pwdAccountLockedTime;x-tag' => '000001010000Z',
                ],
            )),
            $this->context(),
        );
    }

    #[DataProvider('lockNameProvider')]
    public function test_disabling_the_account_is_passed_on_as_it_is(string $lock): void
    {
        $update = $this->update(Change::replace(
            $lock,
            '000001010000Z',
        ));

        $this->subject->handle(
            $update,
            $this->context(),
        );

        self::assertEquals(
            $update,
            $this->dispatched,
        );
    }

    public function test_disabling_the_account_in_another_spelling_of_its_time_is_passed_on(): void
    {
        $update = $this->update(Change::replace(
            'pwdAccountLockedTime',
            '00000101000000Z',
        ));

        $this->subject->handle(
            $update,
            $this->context(),
        );

        self::assertEquals(
            $update,
            $this->dispatched,
        );
    }

    public function test_setting_the_lock_to_a_time_is_refused(): void
    {
        try {
            $this->subject->handle(
                $this->update(Change::replace(
                    'pwdAccountLockedTime',
                    '20260520120000Z',
                )),
                $this->context(),
            );
            self::fail('A lock time set by a client should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertNull($this->dispatched);
    }

    public function test_a_lock_value_that_is_not_a_time_is_left_for_schema_validation(): void
    {
        $update = $this->update(Change::replace(
            'pwdAccountLockedTime',
            'not-a-time',
        ));

        $this->subject->handle(
            $update,
            $this->context(),
        );

        self::assertEquals(
            $update,
            $this->dispatched,
        );
    }

    public function test_the_clients_own_lock_change_stands_over_the_one_a_password_change_derives(): void
    {
        $changedAt = Change::replace(
            'pwdChangedTime',
            '20260520120000Z',
        );

        $this->subject->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [
                    Change::replace(
                        'userPassword',
                        'a-new-password',
                    ),
                    Change::replace(
                        'pwdAccountLockedTime',
                        '000001010000Z',
                    ),
                ],
                [
                    $changedAt,
                    Change::reset('pwdAccountLockedTime'),
                ],
            ),
            $this->context(),
        );

        self::assertEquals(
            [$changedAt],
            $this->dispatchedUpdate()->systemChanges,
        );
    }

    public function test_the_last_change_to_the_lock_decides_whether_the_write_unlocks(): void
    {
        $this->subject->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [
                    Change::reset('pwdAccountLockedTime'),
                    Change::add(
                        'pwdAccountLockedTime',
                        '000001010000Z',
                    ),
                ],
            ),
            $this->context(),
        );

        self::assertSame(
            [],
            $this->dispatchedUpdate()->systemChanges,
        );
    }

    public function test_an_add_carrying_a_lock_time_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->handle(
            new AddCommand($this->accountCarrying('20260520120000Z')),
            $this->context(),
        );
    }

    public function test_an_add_of_a_disabled_account_is_passed_on_as_it_is(): void
    {
        $add = new AddCommand($this->accountCarrying('000001010000Z'));

        $this->subject->handle(
            $add,
            $this->context(),
        );

        self::assertSame(
            $add,
            $this->dispatched,
        );
    }

    public function test_a_modify_leaving_the_lock_is_passed_on_as_it_is_with_no_capture(): void
    {
        $update = $this->update(Change::replace(
            'description',
            'x',
        ));

        $this->subject->handle(
            $update,
            $this->context(),
        );

        self::assertSame(
            [
                $update,
                null,
            ],
            [
                $this->dispatched,
                $this->dispatchedContext?->updateCapture(),
            ],
        );
    }

    public function test_a_system_write_is_passed_on_as_it_is(): void
    {
        $update = $this->update(Change::reset('pwdAccountLockedTime'));

        $this->subject->handle(
            $update,
            WriteContext::system(
                BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
                new ControlBag(),
            ),
        );

        self::assertSame(
            $update,
            $this->dispatched,
        );
    }

    private function accountCarrying(string $lock): Entry
    {
        return Entry::fromArray(
            self::USER_DN,
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'user',
                'sn' => 'User',
                'pwdAccountLockedTime' => $lock,
            ],
        );
    }

    private function update(Change $change): UpdateCommand
    {
        return new UpdateCommand(
            new Dn(self::USER_DN),
            [$change],
        );
    }

    /**
     * @return list<Change>
     */
    private function unlockChanges(): array
    {
        return [
            Change::replace('pwdFailureTime'),
            Change::replace(
                'pwdAccountUnlockedTime',
                '20260520120000.250000Z',
            ),
        ];
    }

    private function context(): WriteContext
    {
        return new WriteContext(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            new ControlBag(),
        );
    }

    private function dispatchedUpdate(): UpdateCommand
    {
        self::assertInstanceOf(
            UpdateCommand::class,
            $this->dispatched,
        );

        return $this->dispatched;
    }
}
