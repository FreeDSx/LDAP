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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Schema;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Ldap\Sync\Consumer\Schema\IndexRebuildingWriter;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class IndexRebuildingWriterTest extends TestCase
{
    #[TestWith([true])]
    #[TestWith([false])]
    public function test_a_stored_entry_has_its_index_rebuilt_only_while_it_is_outdated(bool $isOutdated): void
    {
        $entry = Entry::create('cn=foo,dc=bar');
        $links = LinkDelta::untouched();
        $schema = $this->createStub(DataSyncSchema::class);
        $schema
            ->method('isIndexOutdated')
            ->willReturn($isOutdated);
        $writer = $this->createMock(WriteEntryInterface::class);
        $writer
            ->expects(self::once())
            ->method('store')
            ->with(
                $entry,
                $isOutdated,
                $links,
            );

        $subject = new IndexRebuildingWriter(
            $writer,
            $schema,
        );
        $subject->store(
            $entry,
            links: $links,
        );
    }
}
