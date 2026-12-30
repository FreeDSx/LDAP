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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\NameResolver;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\MatchingEntrySearch;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use Generator;
use PHPUnit\Framework\TestCase;

final class MatchingEntrySearchTest extends TestCase
{
    private int $read = 0;

    public function test_it_reads_no_further_than_the_second_match(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend->method('search')
            ->willReturn(EntryStream::of($this->fiveEntries()));

        $matches = (new MatchingEntrySearch($backend))->matching(Filters::equal(
            'mail',
            'shared@example.com',
        ));

        self::assertSame(
            [2, 2],
            [
                count($matches),
                $this->read,
            ],
        );
    }

    /**
     * @return Generator<int, Entry, mixed, null>
     */
    private function fiveEntries(): Generator
    {
        for ($number = 1; $number <= 5; $number++) {
            $this->read++;

            yield new Entry(new Dn('uid=' . $number . ',dc=example,dc=com'));
        }

        return null;
    }
}
