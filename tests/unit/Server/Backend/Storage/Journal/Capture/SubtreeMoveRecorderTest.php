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

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\SubtreeEnumerator;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\MovedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\SubtreeMoveRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\UnrecordedChanges;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\AnonToken;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_map;
use function array_merge;
use function count;
use function range;

final class SubtreeMoveRecorderTest extends TestCase
{
    private const OLD = 'ou=old,dc=foo,dc=bar';

    private const NEW = 'ou=new,dc=foo,dc=bar';

    /**
     * @var list<list<MovedEntry>> what each call handed to the recorder
     */
    private array $recorded = [];

    public function test_nothing_is_read_where_nothing_is_recorded(): void
    {
        $lister = $this->createMock(ListEntryInterface::class);
        $lister->expects(self::never())
            ->method('list');

        $this->move(
            new UnrecordedChanges(),
            $lister,
            self::OLD,
        );
    }

    public function test_the_moved_entries_are_handed_on_a_thousand_at_a_time(): void
    {
        $this->move(
            $this->recorder(),
            $this->movedSubtree(1001),
            self::OLD,
        );

        self::assertSame(
            [1, 1000, 1],
            array_map(
                count(...),
                $this->recorded,
            ),
        );
    }

    public function test_an_entry_that_is_only_respelled_is_recorded_alone(): void
    {
        $this->move(
            $this->recorder(),
            $this->movedSubtree(1),
            'ou=New,dc=foo,dc=bar',
        );

        self::assertSame(
            [[self::NEW, 'ou=New,dc=foo,dc=bar']],
            $this->recordedDNs(),
        );
    }

    private function move(
        ChangeRecorderInterface $recorder,
        ListEntryInterface $lister,
        string $from,
    ): void {
        $previousDn = new Dn($from);
        $subject = new SubtreeMoveRecorder(
            $recorder,
            new SubtreeEnumerator($lister),
        );

        $subject->record(
            new WriteContext(
                new AnonToken(),
                new ControlBag(),
            ),
            new Entry(new Dn(self::NEW)),
            $previousDn,
            $previousDn->normalize(),
            new Dn(self::NEW),
        );
    }

    private function recorder(): ChangeRecorderInterface
    {
        $recorder = $this->createMock(ChangeRecorderInterface::class);
        $recorder->method('records')
            ->willReturn(true);
        $recorder->method('recordModRDNs')
            ->willReturnCallback(function (array $moved): void {
                /** @var list<MovedEntry> $moved */
                $this->recorded[] = $moved;
            });

        return $recorder;
    }

    private function movedSubtree(int $people): ListEntryInterface
    {
        return EntryFixture::inMemoryStorage(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn(self::NEW)),
            ...array_map(
                static fn(int $i): Entry => new Entry(new Dn("cn=person$i," . self::NEW)),
                range(
                    1,
                    $people,
                ),
            ),
        );
    }

    /**
     * @return list<array{string, string}> each new DN with the one before it
     */
    private function recordedDNs(): array
    {
        return array_map(
            static fn(MovedEntry $moved): array => [
                $moved->entry->getDn()->toString(),
                $moved->previousDn->toString(),
            ],
            array_merge(...$this->recorded),
        );
    }
}
