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
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Write\AccountUnlockWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class AccountUnlockWriteHandlerTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private ?WriteRequestInterface $dispatched = null;

    private AccountUnlockWriteHandler $subject;

    protected function setUp(): void
    {
        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes->method('handle')
            ->willReturnCallback(function (WriteRequestInterface $request): void {
                $this->dispatched = $request;
            });

        $this->subject = new AccountUnlockWriteHandler(
            $writes,
            SchemaResource::Core->load()->merge(SchemaResource::PasswordPolicy->load()),
            FrozenClock::fromString('2026-05-20T12:00:00.250000Z'),
        );
    }

    public function test_deleting_the_lock_clears_the_failures_and_stamps_the_unlock(): void
    {
        $this->subject->handle(
            $this->update(Change::reset('pwdAccountLockedTime')),
            $this->context(),
        );

        self::assertEquals(
            $this->unlockChanges(),
            $this->dispatchedUpdate()->systemChanges,
        );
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

    public function test_setting_the_lock_is_passed_on_as_it_is(): void
    {
        $update = $this->update(Change::replace(
            'pwdAccountLockedTime',
            '000001010000Z',
        ));

        $this->subject->handle(
            $update,
            $this->context(),
        );

        self::assertSame(
            $update,
            $this->dispatched,
        );
    }

    public function test_a_write_leaving_the_lock_is_passed_on_as_it_is(): void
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
            $update,
            $this->dispatched,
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
