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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ReadAheadBuffer;
use PHPUnit\Framework\TestCase;

final class ReadAheadBufferTest extends TestCase
{
    private ReadAheadBuffer $subject;

    protected function setUp(): void
    {
        $this->subject = new ReadAheadBuffer();
    }

    public function test_nothing_is_taken_when_no_message_is_held(): void
    {
        self::assertNull($this->subject->take());
    }

    public function test_messages_are_taken_in_the_order_they_were_appended(): void
    {
        $this->subject->append(self::message(1));
        $this->subject->append(self::message(2));

        self::assertSame(
            [1, 2],
            [$this->subject->take()?->getMessageId(), $this->subject->take()?->getMessageId()],
        );
    }

    public function test_a_prepended_message_is_taken_before_the_ones_held(): void
    {
        $this->subject->append(self::message(1));
        $this->subject->prepend(self::message(2));

        self::assertSame(
            2,
            $this->subject->take()?->getMessageId(),
        );
    }

    public function test_it_is_full_once_it_holds_as_many_messages_as_read_ahead_may(): void
    {
        for ($i = 1; $i < 128; $i++) {
            $this->subject->append(self::message($i));
        }
        self::assertFalse($this->subject->isFull());

        $this->subject->append(self::message(128));

        self::assertTrue($this->subject->isFull());
    }

    public function test_it_is_full_once_it_holds_as_many_bytes_as_read_ahead_may(): void
    {
        $this->subject->append(
            self::message(1),
            65_535,
        );
        self::assertFalse($this->subject->isFull());

        $this->subject->append(
            self::message(2),
            1,
        );

        self::assertTrue($this->subject->isFull());
    }

    public function test_only_the_bytes_of_a_message_taken_are_forgotten(): void
    {
        $this->appendMessagesOf(
            40_000,
            40_000,
            30_000,
        );

        $this->subject->take();
        $isFullAfterOne = $this->subject->isFull();
        $this->subject->take();

        self::assertSame(
            [true, false],
            [$isFullAfterOne, $this->subject->isFull()],
        );
    }

    public function test_a_removed_message_is_no_longer_held_and_only_its_bytes_are_forgotten(): void
    {
        $this->appendMessagesOf(
            40_000,
            40_000,
            30_000,
        );
        [$first, $second, $third] = $this->subject->messages();

        $this->subject->remove($second);
        $isFullAfterOne = $this->subject->isFull();
        $this->subject->remove($third);

        self::assertSame(
            [
                true,
                false,
                [$first],
            ],
            [
                $isFullAfterOne,
                $this->subject->isFull(),
                $this->subject->messages(),
            ],
        );
    }

    public function test_its_messages_are_listed_oldest_first(): void
    {
        $this->appendMessagesOf(
            1,
            1,
            1,
        );
        $this->subject->prepend(self::message(4));

        self::assertSame(
            [
                4,
                1,
                2,
                3,
            ],
            array_map(
                static fn(LdapMessageRequest $message): int => $message->getMessageId(),
                $this->subject->messages(),
            ),
        );
    }

    public function test_it_is_empty_until_a_message_is_held(): void
    {
        self::assertTrue($this->subject->isEmpty());

        $this->subject->append(self::message(1));

        self::assertFalse($this->subject->isEmpty());
    }

    public function test_clearing_it_drops_every_message_and_the_bytes_counted_for_them(): void
    {
        $this->subject->append(
            self::message(1),
            65_536,
        );
        $this->subject->prepend(self::message(2));

        $this->subject->clear();

        self::assertSame(
            [true, false, null],
            [$this->subject->isEmpty(), $this->subject->isFull(), $this->subject->take()],
        );
    }

    /**
     * Appends one message for each byte count, numbered from 1.
     */
    private function appendMessagesOf(int ...$bytes): void
    {
        foreach (array_values($bytes) as $index => $messageBytes) {
            $this->subject->append(
                self::message($index + 1),
                $messageBytes,
            );
        }
    }

    private static function message(int $messageId): LdapMessageRequest
    {
        return new LdapMessageRequest(
            $messageId,
            new UnbindRequest(),
        );
    }
}
