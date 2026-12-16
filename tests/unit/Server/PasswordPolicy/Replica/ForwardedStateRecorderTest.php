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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ForwardedStateRecorderTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=user,dc=foo,dc=bar';

    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const REPLICA_DN = 'cn=replica,dc=foo,dc=bar';

    private WriteHandlerInterface&MockObject $writes;

    private ForwardedStateMerger $merger;

    private AccountStateEvaluator $accountStates;

    private RecordingLogger $logger;

    private ForwardedStateRecorder $subject;

    protected function setUp(): void
    {
        $this->writes = $this->createMock(WriteHandlerInterface::class);
        $this->merger = $this->fromContainer(
            ForwardedStateMerger::class,
            [ClockInterface::class => FrozenClock::fromString(self::NOW)],
        );
        $this->accountStates = $this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => FrozenClock::fromString(self::NOW)],
        );
        $this->logger = new RecordingLogger();
        $this->subject = new ForwardedStateRecorder(
            $this->writes,
            $this->merger,
            $this->createMock(AccessControlInterface::class),
            $this->accountStates,
            new AccountChangeReporter(new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            )),
        );
    }

    public function test_a_merge_that_stored_nothing_logs_no_account_event(): void
    {
        $target = $this->target();
        $this->writes
            ->method('handle')
            ->willReturnCallback(static function (ComputeUpdateCommand $command) use ($target): void {
                ($command->compute)($target);
            });

        $this->subject->record(
            $target,
            $this->lockoutPolicy(),
            $this->threeFailures(),
            BindToken::fromDn(self::REPLICA_DN),
        );

        self::assertSame(
            [],
            $this->logger->events(),
        );
    }

    public function test_a_forward_reaching_the_entry_it_names_is_reported_as_merged(): void
    {
        $this->computeAgainst($this->target());

        self::assertTrue($this->subject->record(
            $this->target(),
            $this->lockoutPolicy(),
            $this->threeFailures(),
            BindToken::fromDn(self::REPLICA_DN),
        ));
    }

    public function test_a_forward_whose_dn_another_entry_took_is_reported_as_not_merged(): void
    {
        $this->computeAgainst(Entry::fromArray(
            self::DN,
            [
                'cn' => ['user'],
                'entryUUID' => ['bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'],
            ],
        ));

        self::assertFalse($this->subject->record(
            $this->target(),
            $this->lockoutPolicy(),
            $this->threeFailures(),
            BindToken::fromDn(self::REPLICA_DN),
        ));
    }

    public function test_a_merge_with_the_account_events_off_keeps_no_capture(): void
    {
        $this->writes
            ->expects(self::once())
            ->method('handle')
            ->with(
                self::isInstanceOf(ComputeUpdateCommand::class),
                self::callback(static fn(WriteContext $context): bool => $context->updateCapture() === null),
            );
        $subject = new ForwardedStateRecorder(
            $this->writes,
            $this->merger,
            $this->createMock(AccessControlInterface::class),
            $this->accountStates,
            new AccountChangeReporter(new EventLogger(null)),
        );

        $subject->record(
            $this->target(),
            $this->lockoutPolicy(),
            $this->threeFailures(),
            BindToken::fromDn(self::REPLICA_DN),
        );
    }

    private function computeAgainst(Entry $locked): void
    {
        $this->writes
            ->method('handle')
            ->willReturnCallback(static function (ComputeUpdateCommand $command) use ($locked): void {
                ($command->compute)($locked);
            });
    }

    private function target(): Entry
    {
        return Entry::fromArray(
            self::DN,
            [
                'cn' => ['user'],
                'entryUUID' => [self::UUID],
            ],
        );
    }

    private function lockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(lockout: new PasswordLockoutRules(
            enabled: true,
            maxFailure: 3,
        ));
    }

    private function threeFailures(): ForwardPasswordPolicyStateRequest
    {
        return new ForwardPasswordPolicyStateRequest(
            self::UUID,
            [
                GeneralizedTime::parse('20260520115700Z'),
                GeneralizedTime::parse('20260520115800Z'),
                GeneralizedTime::parse('20260520115900Z'),
            ],
        );
    }
}
