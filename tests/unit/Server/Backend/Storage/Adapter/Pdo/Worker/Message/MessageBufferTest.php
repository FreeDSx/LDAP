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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\MessageBuffer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Reply;
use PHPUnit\Framework\TestCase;

use function array_filter;
use function str_split;

final class MessageBufferTest extends TestCase
{
    private MessageBuffer $subject;

    protected function setUp(): void
    {
        $this->subject = new MessageBuffer();
    }

    public function test_a_message_that_arrives_in_pieces_is_taken_once_it_is_whole(): void
    {
        $message = Message::of(
            Operation::Query,
            ['SELECT ?', [1 => ["\0\xFF", 2]]],
        );
        $taken = [];

        foreach (str_split($message->toBytes()) as $byte) {
            $taken[] = $this->subject->take();
            $this->subject->add($byte);
        }

        self::assertSame(
            [],
            array_filter($taken),
        );
        self::assertEquals(
            $message,
            $this->subject->take(),
        );
        self::assertNull($this->subject->take());
    }

    public function test_messages_that_arrive_together_are_taken_one_by_one(): void
    {
        $rows = Message::of(
            Reply::Rows,
            [['cn' => 'foo']],
        );
        $done = Message::of(
            Reply::Done,
            [false, 0],
        );
        $this->subject->add($rows->toBytes() . $done->toBytes());

        self::assertEquals(
            [$rows, $done, null],
            [
                $this->subject->take(),
                $this->subject->take(),
                $this->subject->take(),
            ],
        );
    }
}
