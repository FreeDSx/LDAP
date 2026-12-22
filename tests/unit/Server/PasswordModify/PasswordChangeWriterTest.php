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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordModify;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PreparedPassword;
use FreeDSx\Ldap\Server\PasswordModify\PasswordChangeWriter;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordChangeDecision;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PasswordChangeWriterTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private WriteHandlerInterface&MockObject $writes;

    private ?WriteRequestInterface $written = null;

    private ?WriteContext $context = null;

    private PasswordChangeWriter $subject;

    protected function setUp(): void
    {
        $this->writes = $this->createMock(WriteHandlerInterface::class);
        $this->writes
            ->method('handle')
            ->willReturnCallback(function (
                WriteRequestInterface $request,
                WriteContext $context,
            ): void {
                $this->written = $request;
                $this->context = $context;
            });
        $this->subject = new PasswordChangeWriter(
            $this->writes,
            new AccountChangeReporter(new EventLogger(null)),
            $this->fromConnectionScope(PasswordPolicyChangeGuard::class),
        );
    }

    public function test_the_password_is_replaced_with_the_policy_bookkeeping_as_system_changes(): void
    {
        $bookkeeping = Change::replace(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            '20261214120000Z',
        );

        $this->write(new PasswordChangeDecision(new OperationalChanges([$bookkeeping])));

        self::assertInstanceOf(
            UpdateCommand::class,
            $this->written,
        );
        self::assertEquals(
            [
                [Change::replace(
                    'userPassword',
                    '{CLEAR}new-secret',
                )],
                [$bookkeeping],
            ],
            [
                $this->written->changes,
                $this->written->systemChanges,
            ],
        );
    }

    public function test_the_password_is_written_as_one_the_server_hashed_itself(): void
    {
        $this->write(PasswordChangeDecision::none());

        self::assertTrue($this->context?->storesServerHashedPassword());
    }

    public function test_an_unlock_the_write_stored_is_reported(): void
    {
        $logger = new RecordingLogger();
        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes
            ->method('handle')
            ->willReturnCallback(static function (
                WriteRequestInterface $request,
                WriteContext $context,
            ): void {
                $context->updateCapture()?->found(Entry::fromArray(
                    self::USER_DN,
                    [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => ['20261214120000Z']],
                ));
                $context->updateCapture()?->stored(Entry::fromArray(self::USER_DN));
            });
        $this->subject = new PasswordChangeWriter(
            $writes,
            new AccountChangeReporter(new EventLogger(
                $logger,
                EventLogPolicy::all(),
            )),
            $this->fromConnectionScope(PasswordPolicyChangeGuard::class),
        );

        $this->write(PasswordChangeDecision::none());

        self::assertSame(
            [[EventContext::DN => self::USER_DN]],
            $logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::TARGET,
            ),
        );
    }

    private function write(PasswordChangeDecision $decision): void
    {
        $this->subject->write(
            new TargetEntry(
                Entry::create(self::USER_DN),
                isSelf: true,
            ),
            new PreparedPassword(
                '{CLEAR}new-secret',
                null,
                $decision,
            ),
            BindToken::fromDn(self::USER_DN),
            new ControlBag(),
        );
    }
}
