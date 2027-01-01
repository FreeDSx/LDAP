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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class DataSyncSchemaTest extends TestCase
{
    private InMemoryStorage $storage;

    private SharedSyncState $shared;

    private DataSyncMarker $marker;

    private DataSyncSchema $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->shared = new SharedSyncState(
            $this->storage,
            $this->storage,
        );
        $this->marker = new DataSyncMarker(
            $this->storage,
            $this->storage,
        );
        $this->marker->write(new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        ));
        $this->subject = $this->started();
    }

    public function test_it_is_awaited_only_until_the_first_complete_copy_arrives(): void
    {
        $awaited = [$this->subject->isAwaited()];
        $this->shared->markComplete();
        $awaited[] = $this->subject->isAwaited();
        $this->shared->markPartial();
        $awaited[] = $this->subject->isAwaited();

        self::assertSame(
            [true, false, false],
            $awaited,
        );
    }

    public function test_a_set_stored_while_connected_is_used_by_the_next_connection(): void
    {
        $before = $this->subject->adopt();
        $this->storeColors();

        self::assertSame(
            $before,
            $this->subject->current(),
        );
        self::assertNotNull($this->subject->adopt()->schema->getAttributeType('acmeColor'));
    }

    public function test_the_index_is_outdated_until_a_refresh_completes(): void
    {
        $this->subject->adopt();
        $outdated = [$this->subject->isIndexOutdated()];
        $this->subject->completeRefresh();
        $outdated[] = $this->subject->isIndexOutdated();

        self::assertSame(
            [true, false],
            $outdated,
        );
    }

    public function test_the_index_is_outdated_after_a_restart_only_under_another_schema(): void
    {
        $this->subject->adopt();
        $this->subject->completeRefresh();

        $same = $this->started();
        $same->adopt();
        $this->storeColors();
        $other = $this->started();
        $other->adopt();

        self::assertSame(
            [false, true],
            [
                $same->isIndexOutdated(),
                $other->isIndexOutdated(),
            ],
        );
    }

    public function test_the_index_is_outdated_once_a_schema_returns_after_an_unfinished_refresh_under_another(): void
    {
        $this->subject->adopt();
        $this->subject->completeRefresh();
        $this->storeColors();
        $this->subject->adopt();
        $this->storage->remove(SchemaSetFixture::entry('acme')->getDn()->normalize());
        $this->subject->adopt();

        self::assertTrue($this->subject->isIndexOutdated());
    }

    private function started(): DataSyncSchema
    {
        return new DataSyncSchema(
            SchemaSetFixture::servedFrom($this->storage),
            $this->shared,
            $this->marker,
        );
    }

    private function storeColors(): void
    {
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry('acme')));
    }
}
