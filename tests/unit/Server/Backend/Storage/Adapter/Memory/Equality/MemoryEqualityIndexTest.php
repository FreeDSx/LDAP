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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class MemoryEqualityIndexTest extends TestCase
{
    use ServerContainerTrait;

    private const ALICE = 'cn=alice,dc=ex,dc=com';

    private MemoryEqualityIndex $subject;

    protected function setUp(): void
    {
        $this->subject = new MemoryEqualityIndex($this->fromContainer(MemoryEqualityKeys::class));
    }

    public function test_a_written_entry_is_a_candidate_for_each_value_it_holds(): void
    {
        $this->subject->recordWrite(
            self::ALICE,
            $this->entry(
                'alice',
                'al',
            ),
            null,
        );

        self::assertSame(
            [
                [self::ALICE => true],
                [self::ALICE => true],
            ],
            [
                $this->subject->candidates(
                    'uid',
                    'ALICE',
                ),
                $this->subject->candidates(
                    'userid',
                    'al',
                ),
            ],
        );
    }

    public function test_a_rewritten_entry_is_no_candidate_for_a_value_it_dropped(): void
    {
        $previous = $this->entry('alice');
        $this->subject->recordWrite(
            self::ALICE,
            $previous,
            null,
        );

        $this->subject->recordWrite(
            self::ALICE,
            $this->entry('al'),
            $previous,
        );

        self::assertSame(
            [],
            $this->subject->candidates(
                'uid',
                'alice',
            ),
        );
    }

    public function test_a_forgotten_entry_is_no_candidate(): void
    {
        $entry = $this->entry('alice');
        $this->subject->recordWrite(
            self::ALICE,
            $entry,
            null,
        );

        $this->subject->forget(
            self::ALICE,
            $entry,
        );

        self::assertSame(
            [],
            $this->subject->candidates(
                'uid',
                'alice',
            ),
        );
    }

    public function test_a_moved_entry_is_a_candidate_under_its_new_dn(): void
    {
        $entry = $this->entry('alice');
        $this->subject->recordWrite(
            self::ALICE,
            $entry,
            null,
        );

        $this->subject->move(
            self::ALICE,
            'cn=alice,ou=moved,dc=ex,dc=com',
            $entry,
        );

        self::assertSame(
            ['cn=alice,ou=moved,dc=ex,dc=com' => true],
            $this->subject->candidates(
                'uid',
                'alice',
            ),
        );
    }

    public function test_an_attribute_that_is_not_indexed_has_no_candidates_to_answer_with(): void
    {
        $this->subject->recordWrite(
            self::ALICE,
            $this->entry('alice'),
            null,
        );

        self::assertNull($this->subject->candidates(
            'cn',
            'alice',
        ));
    }

    private function entry(string ...$uids): Entry
    {
        return Entry::fromArray(
            self::ALICE,
            ['cn' => ['alice'], 'uid' => $uids],
        );
    }
}
