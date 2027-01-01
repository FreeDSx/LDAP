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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\HeldAdds;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use PHPUnit\Framework\TestCase;

final class HeldAddsTest extends TestCase
{
    private HeldAdds $subject;

    private InMemoryChangeJournal $journal;

    protected function setUp(): void
    {
        $this->subject = new HeldAdds();
        $this->journal = new InMemoryChangeJournal();
    }

    public function test_more_adds_than_one_append_takes_are_journaled_as_they_were_held(): void
    {
        $adds = array_map(
            $this->add(...),
            range(
                1,
                1801,
            ),
        );
        $this->subject->start();
        array_walk(
            $adds,
            fn(PendingChange $add) => $this->subject->hold($add),
        );

        $this->subject->appendTo($this->journal);

        self::assertEquals(
            $adds,
            array_map(
                static fn(ChangeRecord $record): PendingChange => $record->change,
                iterator_to_array(
                    $this->journal->read(limit: 2000),
                    preserve_keys: false,
                ),
            ),
        );
    }

    private function add(int $number): PendingChange
    {
        return new PendingChange(
            ChangeType::Add,
            new Dn("cn=Zoë\n{$number},dc=example,dc=com"),
            sprintf(
                '11111111-1111-4111-8111-%012d',
                $number,
            ),
            AuthzId::fromUsername('admin'),
        );
    }
}
