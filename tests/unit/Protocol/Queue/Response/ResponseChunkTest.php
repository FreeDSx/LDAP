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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseChunk;
use PHPUnit\Framework\TestCase;

final class ResponseChunkTest extends TestCase
{
    public function test_it_is_full_once_it_holds_its_size(): void
    {
        $subject = new ResponseChunk(2);
        $subject->add($this->message());

        self::assertFalse($subject->isFull());

        $subject->add($this->message());

        self::assertTrue($subject->isFull());
    }

    public function test_taking_returns_what_it_held_and_empties_it(): void
    {
        $subject = new ResponseChunk(2);
        $message = $this->message();
        $subject->add($message);

        self::assertSame(
            [$message],
            $subject->take(),
        );
        self::assertTrue($subject->isEmpty());
    }

    private function message(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SearchResultEntry(Entry::create('cn=foo,dc=bar')),
        );
    }
}
