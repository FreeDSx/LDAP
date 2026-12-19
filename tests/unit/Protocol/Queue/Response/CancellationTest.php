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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue\Response;

use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use PHPUnit\Framework\MockObject\Rule\InvocationOrder;
use PHPUnit\Framework\TestCase;

final class CancellationTest extends TestCase
{
    private Cancellation $subject;

    private LdapMessageRequest $cancel;

    protected function setUp(): void
    {
        $this->subject = new Cancellation();
        $this->cancel = new LdapMessageRequest(
            3,
            new CancelRequest(2),
        );
    }

    public function test_a_cancel_the_producer_never_looked_at_is_unobserved(): void
    {
        $this->subject->offer($this->cancel);

        self::assertSame(
            $this->cancel,
            $this->subject->unobservedCancel(),
        );
    }

    public function test_a_cancel_the_producer_looked_at_is_observed(): void
    {
        $this->subject->offer($this->cancel);
        $this->subject->isSignalled();

        self::assertNull($this->subject->unobservedCancel());
    }

    public function test_an_abandon_is_never_an_unobserved_cancel(): void
    {
        $this->subject->offer(new LdapMessageRequest(
            3,
            new AbandonRequest(2),
        ));

        self::assertNull($this->subject->unobservedCancel());
    }

    public function test_offering_nothing_keeps_the_signal_already_held(): void
    {
        $this->subject->offer($this->cancel);
        $this->subject->offer(null);

        self::assertSame(
            $this->cancel,
            $this->subject->signal(),
        );
    }

    public function test_a_token_the_writer_never_armed_is_never_due_and_never_polls(): void
    {
        self::assertSame(
            INF,
            $this->subject->dueAt(),
        );
        self::assertSame(
            INF,
            $this->subject->checkpoint(1_000.0),
        );
    }

    public function test_an_armed_token_is_first_due_a_poll_interval_after_it_was_armed(): void
    {
        $this->armed($this->pollerExpecting(self::never()));

        self::assertSame(
            100.0 + QueueWriterConfig::POLL_SECONDS,
            $this->subject->dueAt(),
        );
    }

    public function test_a_check_before_the_due_time_does_not_poll(): void
    {
        $this->armed($this->pollerExpecting(self::never()));

        self::assertSame(
            100.0 + QueueWriterConfig::POLL_SECONDS,
            $this->subject->checkpoint(100.1),
        );
    }

    public function test_a_check_past_the_due_time_polls_and_puts_the_next_check_off(): void
    {
        $this->armed($this->pollerExpecting(self::once()));

        self::assertSame(
            100.3 + QueueWriterConfig::POLL_SECONDS,
            $this->subject->checkpoint(100.3),
        );
    }

    public function test_a_poll_by_the_writer_puts_the_next_check_off_without_another_poll(): void
    {
        $this->armed($this->pollerExpecting(self::once()));
        $this->subject->poll(100.2);

        self::assertSame(
            100.2 + QueueWriterConfig::POLL_SECONDS,
            $this->subject->checkpoint(100.3),
        );
    }

    public function test_a_check_that_polls_a_signal_stops_the_read_and_counts_as_looking_at_it(): void
    {
        $this->armed($this->pollerExpecting(
            self::once(),
            $this->cancel,
        ));

        try {
            $this->subject->checkpoint(100.3);
            self::fail('The check did not stop the read.');
        } catch (OperationSignalledException) {
        }

        self::assertNull($this->subject->unobservedCancel());
    }

    public function test_a_signal_already_offered_stops_the_read_without_polling_again(): void
    {
        $this->armed($this->pollerExpecting(self::never()));
        $this->subject->offer($this->cancel);

        $this->expectException(OperationSignalledException::class);

        $this->subject->checkpoint(100.3);
    }

    public function test_holding_a_signal_does_not_count_as_the_producer_looking_at_it(): void
    {
        $this->subject->offer($this->cancel);

        self::assertTrue($this->subject->holdsSignal());
        self::assertFalse($this->subject->holdsAbandonOrUnbind());
        self::assertSame(
            $this->cancel,
            $this->subject->unobservedCancel(),
        );
    }

    public function test_an_abandon_and_an_unbind_are_held_as_leaving_nobody_to_answer(): void
    {
        $this->subject->offer(new LdapMessageRequest(
            3,
            new AbandonRequest(2),
        ));
        $unbound = new Cancellation();
        $unbound->offer(new LdapMessageRequest(
            3,
            new UnbindRequest(),
        ));

        self::assertTrue($this->subject->holdsAbandonOrUnbind());
        self::assertTrue($unbound->holdsAbandonOrUnbind());
    }

    private function armed(SignalPoller $poller): void
    {
        $this->subject->arm(
            $poller,
            2,
            QueueWriterConfig::polled(),
            100.0,
        );
    }

    private function pollerExpecting(
        InvocationOrder $polls,
        ?LdapMessageRequest $signal = null,
    ): SignalPoller {
        $poller = $this->createMock(SignalPoller::class);
        $poller
            ->expects($polls)
            ->method('poll')
            ->willReturn($signal);

        return $poller;
    }
}
