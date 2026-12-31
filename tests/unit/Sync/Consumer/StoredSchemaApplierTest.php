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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\StoredSchemaApplier;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class StoredSchemaApplierTest extends TestCase
{
    private InMemoryStorage $storage;

    /**
     * @var list<bool> Whether each applier built knows the stored color attribute.
     */
    private array $built = [];

    /**
     * @var list<int> The position of each applier settled, in the order they were built.
     */
    private array $settled = [];

    private StoredSchemaApplier $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new StoredSchemaApplier(
            SchemaSetFixture::servedFrom($this->storage),
            $this->applierFor(...),
        );
    }

    public function test_a_refresh_after_a_set_is_stored_uses_an_applier_built_with_it(): void
    {
        $this->subject->beginRefresh();
        $this->subject->settle();
        $this->storeColors();

        $this->subject->beginRefresh();
        $this->subject->settle();

        self::assertSame(
            [[false, true], [0, 1]],
            [$this->built, $this->settled],
        );
    }

    public function test_a_refresh_under_the_same_sets_keeps_its_applier(): void
    {
        $this->storeColors();

        $this->subject->beginRefresh();
        $this->subject->beginRefresh();

        self::assertSame(
            [true],
            $this->built,
        );
    }

    public function test_a_set_stored_during_a_refresh_waits_for_the_next(): void
    {
        $this->subject->beginRefresh();
        $this->storeColors();

        $this->subject->settle();

        self::assertSame(
            [false],
            $this->built,
        );
    }

    private function storeColors(): void
    {
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry('acme')));
    }

    private function applierFor(ResolvedSchema $schema): ChangeApplierInterface
    {
        $position = count($this->built);
        $this->built[] = $schema->schema->getAttributeType('acmeColor') !== null;

        $applier = $this->createStub(ChangeApplierInterface::class);
        $applier
            ->method('settle')
            ->willReturnCallback(function () use ($position): void {
                $this->settled[] = $position;
            });

        return $applier;
    }
}
