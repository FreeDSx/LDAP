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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\EntryIndexReindexer;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DnKeyRebuilderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild\IndexRebuildStepsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;

use function sort;

final class EntryIndexReindexerPagingTest extends TestCase
{
    use PdoListFixtureTrait;

    /**
     * @var list<string>
     */
    private array $restored = [];

    private EntryIndexReindexer $subject;

    protected function setUp(): void
    {
        $this->openListStore();

        foreach (['ou=people,dc=example,dc=com', 'cn=alice,ou=people,dc=example,dc=com', 'o=other'] as $dn) {
            $this->store(
                $dn,
                new Attribute(
                    'description',
                    'stored',
                ),
            );
        }

        $writer = $this->createMock(WriteEntryInterface::class);
        $writer
            ->method('store')
            ->willReturnCallback(function (
                Entry $entry,
                bool $rebuildIndexes,
                LinkDelta $links,
            ): void {
                $this->restored[] = $entry->getDn()->toString();
                $this->storage->store(
                    $entry,
                    $rebuildIndexes,
                    $links,
                );
            });

        $this->subject = new EntryIndexReindexer(
            $this->container->get(ReadEntryInterface::class),
            $this->container->get(ListEntryInterface::class),
            $writer,
            $this->container->get(TransactionalWriteInterface::class),
            $this->container->get(DnKeyRebuilderInterface::class),
            $this->container->get(NamingContextKeyStoreInterface::class),
            $this->container->get(IndexRebuildStepsInterface::class),
            pageSize: 1,
        );
    }

    public function test_a_reindex_read_a_page_at_a_time_restores_every_stored_entry_once(): void
    {
        $this->subject->reindex();
        sort($this->restored);

        self::assertSame(
            [
                'cn=alice,ou=people,dc=example,dc=com',
                'dc=example,dc=com',
                'o=other',
                'ou=people,dc=example,dc=com',
            ],
            $this->restored,
        );
    }
}
