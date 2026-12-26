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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\EntryIndexReindexer;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DnKeyRebuilderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild\IndexRebuildStepsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_map;
use function array_unique;
use function array_values;
use function count;
use function iterator_to_array;
use function sort;

final class EntryIndexReindexerTest extends TestCase
{
    use ServerContainerTrait;

    /**
     * @var list<string>
     */
    private array $restored = [];

    /**
     * @var list<?int>
     */
    private array $pageLimits = [];

    private EntryIndexReindexer $subject;

    protected function setUp(): void
    {
        $storage = $this->fromContainer(WriteEntryInterface::class);

        foreach (['ou=people', 'cn=alice,ou=people', 'cn=bob,ou=people', 'cn=carol'] as $relative) {
            $storage->store(EntryFixture::withUuid(Entry::fromArray(
                $relative . ',dc=foo,dc=bar',
                ['objectClass' => ['top', 'extensibleObject']],
            )));
        }

        $this->subject = $this->reindexerOf(
            $this->recordingWriter($storage),
            $this->recordingLister(),
            1,
        );
    }

    public function test_a_reindex_read_a_page_at_a_time_restores_every_stored_entry_once(): void
    {
        $this->subject->reindex();

        self::assertSame(
            $this->storedDNs(),
            $this->sorted($this->restored),
        );
    }

    public function test_a_reindex_lists_the_entry_names_one_page_at_a_time(): void
    {
        $this->subject->reindex();

        self::assertSame(
            [1],
            array_values(array_unique($this->pageLimits)),
        );
        self::assertGreaterThan(
            1,
            count($this->pageLimits),
        );
    }

    public function test_a_page_size_below_one_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->reindexerOf(
            $this->fromContainer(WriteEntryInterface::class),
            $this->fromContainer(ListEntryInterface::class),
            0,
        );
    }

    private function reindexerOf(
        WriteEntryInterface $writer,
        ListEntryInterface $lister,
        int $pageSize,
    ): EntryIndexReindexer {
        return new EntryIndexReindexer(
            $this->fromContainer(ReadEntryInterface::class),
            $lister,
            $writer,
            $this->fromContainer(TransactionalWriteInterface::class),
            $this->fromContainer(DnKeyRebuilderInterface::class),
            $this->fromContainer(NamingContextKeyStoreInterface::class),
            $this->fromContainer(IndexRebuildStepsInterface::class),
            $pageSize,
        );
    }

    private function recordingLister(): ListEntryInterface
    {
        $storage = $this->fromContainer(ListEntryInterface::class);
        $lister = $this->createMock(ListEntryInterface::class);
        $lister
            ->method('list')
            ->willReturnCallback(function (StorageListOptions $options) use ($storage): EntryStream {
                $this->pageLimits[] = $options->bounds->limit();

                return $storage->list($options);
            });

        return $lister;
    }

    private function recordingWriter(WriteEntryInterface $storage): WriteEntryInterface
    {
        $writer = $this->createMock(WriteEntryInterface::class);
        $writer
            ->method('store')
            ->willReturnCallback(function (
                Entry $entry,
                bool $rebuildIndexes,
                LinkDelta $links,
            ) use ($storage): void {
                $this->restored[] = $entry->getDn()->toString();
                $storage->store(
                    $entry,
                    $rebuildIndexes,
                    $links,
                );
            });

        return $writer;
    }

    /**
     * @return list<string>
     */
    private function storedDNs(): array
    {
        return $this->sorted(array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array(
                $this->fromContainer(ListEntryInterface::class)->list(StorageListOptions::matchAll(
                    new Dn(''),
                    subtree: true,
                ))->entries(),
                false,
            ),
        ));
    }

    /**
     * @param list<string> $entryDNs
     * @return list<string>
     */
    private function sorted(array $entryDNs): array
    {
        sort($entryDNs);

        return $entryDNs;
    }
}
