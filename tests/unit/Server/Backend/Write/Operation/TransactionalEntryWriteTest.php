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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use Closure;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\ReadEntry\PreReadControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoEntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadUpdateTargetInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteUpdateTargetInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ModifiedEntry;
use FreeDSx\Ldap\Server\Backend\Write\Operation\TransactionalEntryWrite;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteControlEvaluator;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use PHPUnit\Framework\Constraint\Constraint;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Backend\Storage\ReissuingTransaction;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class TransactionalEntryWriteTest extends TestCase
{
    use ServerContainerTrait;

    private const GROUP = 'cn=Admins,dc=example,dc=com';

    private const USER = 'cn=foo,dc=example,dc=com';

    private ReadEntryInterface&MockObject $reader;

    private AssertionEvaluator $assertions;

    private TransactionalEntryWrite $subject;

    private InMemoryStorage $storage;

    private EntryUpdateCapture $capture;

    private WriteContext $capturing;

    protected function setUp(): void
    {
        $this->reader = $this->createMock(ReadEntryInterface::class);
        $this->assertions = $this->fromContainer(AssertionEvaluator::class);
        $this->subject = $this->fromContainer(
            TransactionalEntryWrite::class,
            [ReadEntryInterface::class => $this->reader],
        );

        $this->storage = EntryFixture::inMemoryStorage(Entry::fromArray(
            self::USER,
            [
                'cn' => ['foo'],
                'description' => ['found'],
            ],
        ));
        $this->capture = new EntryUpdateCapture('description');
        $this->capturing = WriteContext::bookkeeping(
            new SystemToken(),
            new ControlBag(),
        )->withUpdateCapture($this->capture);
    }

    public function test_a_delete_a_control_reads_loads_every_link_of_its_target(): void
    {
        $this->expectTargetReadWithLinkCap(null);
        $controls = new ControlBag(new PreReadControl('member'));

        $this->subject->delete(
            new Dn(self::GROUP),
            new WriteContext(
                new AnonToken(),
                $controls,
                controlEvaluator: new WriteControlEvaluator(
                    $this->assertions,
                    new AnonToken(),
                    $controls,
                ),
            ),
            static function (): void {},
        );
    }

    public function test_a_delete_no_control_reads_leaves_the_links_of_its_target_unread(): void
    {
        $this->expectTargetReadWithLinkCap(0);

        $this->subject->delete(
            new Dn(self::GROUP),
            new WriteContext(
                new AnonToken(),
                new ControlBag(),
            ),
            static function (): void {},
        );
    }

    public function test_an_update_captures_its_entry_as_found_and_as_stored(): void
    {
        $this->storingWrites()->update(
            new Dn(self::USER),
            new EntryProjection(),
            $this->capturing,
            static fn(Entry $current): ModifiedEntry => new ModifiedEntry(
                $current->set(
                    'description',
                    'stored',
                ),
                LinkDelta::untouched(),
            ),
        );

        self::assertSame(
            ['description' => ['found']],
            $this->capture->before()?->toArray(),
        );
        self::assertSame(
            ['description' => ['stored']],
            $this->capture->after()?->toArray(),
        );
    }

    public function test_a_server_raised_update_captures_its_entry_as_found_and_as_stored(): void
    {
        $this->storingWrites()->updateIfPresent(
            new Dn(self::USER),
            $this->capturing,
            static fn(Entry $current): Entry => $current->set(
                'description',
                'stored',
            ),
        );

        self::assertSame(
            ['description' => ['found']],
            $this->capture->before()?->toArray(),
        );
        self::assertSame(
            ['description' => ['stored']],
            $this->capture->after()?->toArray(),
        );
    }

    public function test_a_reissued_update_captures_what_its_committed_attempt_found_and_stored(): void
    {
        $writes = $this->reissuingWrites(fn() => $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            self::USER,
            [
                'cn' => ['foo'],
                'description' => ['changed'],
            ],
        ))));

        $writes->updateIfPresent(
            new Dn(self::USER),
            $this->capturing,
            static fn(Entry $current): Entry => $current->set(
                'description',
                'stored',
            ),
        );

        self::assertSame(
            ['description' => ['changed']],
            $this->capture->before()?->toArray(),
        );
        self::assertSame(
            ['description' => ['stored']],
            $this->capture->after()?->toArray(),
        );
    }

    public function test_a_reissued_update_whose_committed_attempt_finds_the_entry_gone_captures_nothing(): void
    {
        $writes = $this->reissuingWrites(fn() => $this->storage->remove(new Dn(self::USER)));

        $writes->updateIfPresent(
            new Dn(self::USER),
            $this->capturing,
            static fn(Entry $current): Entry => $current->set(
                'description',
                'stored',
            ),
        );

        self::assertFalse($this->capture->isStored());
    }

    public function test_a_reissued_update_whose_committed_attempt_writes_nothing_captures_nothing(): void
    {
        $attempts = 0;

        $this->reissuingWrites(static function (): void {})->update(
            new Dn(self::USER),
            new EntryProjection(),
            $this->capturing,
            static function (Entry $current) use (&$attempts): ?ModifiedEntry {
                return ++$attempts > 1
                    ? null
                    : new ModifiedEntry(
                        $current->set(
                            'description',
                            'stored',
                        ),
                        LinkDelta::untouched(),
                    );
            },
        );

        self::assertFalse($this->capture->isStored());
    }

    public function test_an_update_reuses_the_update_target_and_hands_the_producer_a_copy(): void
    {
        $original = $this->userEntry();
        $links = new LinkDelta();
        $references = $this->createMock(ReferenceIntegrityInterface::class);
        $references
            ->expects(self::never())
            ->method('unresolvedReferences');

        $writes = $this->targetAwareWrites(
            $original,
            self::equalTo($links),
            linksTouched: false,
            references: $references,
        );

        $handed = null;
        $writes->update(
            new Dn(self::USER),
            EntryProjection::unbounded(),
            $this->capturing,
            static function (Entry $current) use (&$handed, $links): ModifiedEntry {
                $handed = $current;

                return new ModifiedEntry(
                    $current->set(
                        'description',
                        'stored',
                    ),
                    $links,
                );
            },
        );

        self::assertNotSame(
            $original,
            $handed,
        );
        self::assertSame(
            ['found'],
            $original->get('description')?->getValues(),
        );
    }

    public function test_a_server_raised_update_reuses_the_update_target_and_skips_reference_checks(): void
    {
        $original = $this->userEntry();
        $references = $this->createMock(ReferenceIntegrityInterface::class);
        $references
            ->expects(self::never())
            ->method('unresolvedReferences');

        $writes = $this->targetAwareWrites(
            $original,
            self::callback(static fn(LinkDelta $links): bool => $links->isUntouched()),
            linksTouched: false,
            expectedLinkCap: 0,
            references: $references,
        );

        $handed = null;
        $writes->updateIfPresent(
            new Dn(self::USER),
            $this->capturing,
            static function (Entry $current) use (&$handed): Entry {
                $handed = $current;

                return $current->set(
                    'description',
                    'stored',
                );
            },
        );

        self::assertNotSame(
            $original,
            $handed,
        );
        self::assertSame(
            ['found'],
            $original->get('description')?->getValues(),
        );
    }

    private function userEntry(): Entry
    {
        return Entry::fromArray(
            self::USER,
            [
                'cn' => ['foo'],
                'description' => ['found'],
            ],
        );
    }

    private function targetAwareWrites(
        Entry $original,
        Constraint $links,
        bool $linksTouched = true,
        ?int $expectedLinkCap = null,
        ?ReferenceIntegrityInterface $references = null,
    ): TransactionalEntryWrite {
        $target = new PdoEntryUpdateTarget(
            $original,
            42,
            1,
            'uuid-42',
            null,
            false,
        );
        $reader = $this->createMockForIntersectionOfInterfaces([
            ReadEntryInterface::class,
            ReadUpdateTargetInterface::class,
        ]);
        $writer = $this->createMockForIntersectionOfInterfaces([
            WriteEntryInterface::class,
            WriteUpdateTargetInterface::class,
            RowLockableInterface::class,
        ]);

        $find = $reader
            ->expects(self::once())
            ->method('findForUpdate')
            ->willReturn($target);
        if ($expectedLinkCap !== null) {
            $find->with(
                self::anything(),
                self::callback(static fn(EntryProjection $projection): bool => $projection->linkCap === $expectedLinkCap),
            );
        }

        $writer
            ->expects(self::once())
            ->method('storeUpdate')
            ->with(
                self::callback(static fn(mixed $received): bool => $received instanceof PdoEntryUpdateTarget
                    && $received->entryId === 42
                    && $received->entry->get('description')?->getValues() === ['found']),
                self::callback(static fn(Entry $stored): bool => $stored->get('description')?->getValues() === ['stored']),
                $links,
            )
            ->willReturn($linksTouched);
        $writer
            ->expects(self::never())
            ->method('store');

        $overrides = [
            ReadEntryInterface::class => $reader,
            WriteEntryInterface::class => $writer,
            RowLockableInterface::class => $writer,
        ];
        if ($references !== null) {
            $overrides[ReferenceIntegrityInterface::class] = $references;
        }

        return $this->fromContainer(
            TransactionalEntryWrite::class,
            $overrides,
        );
    }

    /**
     * Writes through the production wiring to this test's storage.
     */
    private function storingWrites(): TransactionalEntryWrite
    {
        return $this->fromContainer(
            TransactionalEntryWrite::class,
            [InMemoryStorage::class => $this->storage],
        );
    }

    /**
     * The same writes, with the first transaction rolled back and reissued once the given change is made.
     *
     * @param Closure(): void $betweenAttempts
     */
    private function reissuingWrites(Closure $betweenAttempts): TransactionalEntryWrite
    {
        return $this->fromContainer(
            TransactionalEntryWrite::class,
            [
                InMemoryStorage::class => $this->storage,
                TransactionalWriteInterface::class => new ReissuingTransaction(
                    $this->storage,
                    $betweenAttempts,
                ),
            ],
        );
    }

    private function expectTargetReadWithLinkCap(?int $linkCap): void
    {
        $this->reader
            ->expects(self::once())
            ->method('find')
            ->with(
                self::anything(),
                self::callback(static fn(EntryProjection $projection): bool => $projection->linkCap === $linkCap),
            )
            ->willReturn(Entry::fromArray(
                self::GROUP,
                ['cn' => ['Admins']],
            ));
    }
}
