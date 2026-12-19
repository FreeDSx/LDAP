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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

use function array_map;
use function count;
use function iterator_to_array;
use function range;

trait SignalledListStorageContractTests
{
    public function test_a_list_stops_once_the_client_gives_up_on_the_operation_it_serves(): void
    {
        $listed = 0;

        try {
            foreach ($this->signalledList(new ScriptedOperationSignal(stopsAfter: 2))->entries() as $ignored) {
                $listed++;
            }
            self::fail('The list was not stopped.');
        } catch (OperationSignalledException) {
        }

        self::assertLessThan(
            count($this->signalledEntries()),
            $listed,
        );
    }

    public function test_a_list_no_client_signal_can_stop_reads_every_entry(): void
    {
        self::assertCount(
            count($this->signalledEntries()),
            iterator_to_array(
                $this->signalledList(new NoOperationSignal())->entries(),
                false,
            ),
        );
    }

    public function test_a_sorted_list_reads_its_entries_only_once_it_is_read(): void
    {
        $signal = new ScriptedOperationSignal(armed: false);
        $stream = $this->signalledList(
            $signal,
            [SortKey::ascending('cn')],
        );
        $signal->arm();

        $this->expectException(OperationSignalledException::class);

        iterator_to_array($stream->entries());
    }

    abstract protected function makeStorageContainer(Entry ...$entries): Container;

    /**
     * @param list<SortKey> $sortKeys
     */
    private function signalledList(
        OperationSignalInterface $signal,
        array $sortKeys = [],
    ): EntryStream {
        return $this->makeStorageContainer(...$this->signalledEntries())
            ->get(ListEntryInterface::class)
            ->list(new StorageListOptions(
                scope: new ListScope(
                    baseDn: new Dn('dc=foo,dc=bar'),
                    subtree: true,
                ),
                filter: new AndFilter(),
                sortKeys: $sortKeys,
                bounds: new ReadBounds(signal: $signal),
            ));
    }

    /**
     * @return list<Entry>
     */
    private function signalledEntries(): array
    {
        return [
            new Entry(new Dn('dc=foo,dc=bar')),
            ...array_map(
                static fn(int $i): Entry => new Entry(
                    new Dn("cn=user$i,dc=foo,dc=bar"),
                    new Attribute(
                        'cn',
                        "user$i",
                    ),
                ),
                range(
                    1,
                    6,
                ),
            ),
        ];
    }
}
