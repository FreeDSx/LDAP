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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use FreeDSx\Ldap\Sync\Provider\Source\SyncRefresher;
use Generator;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SyncRefresherTest extends TestCase
{
    use ServerContainerTrait;

    private const UUID_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const UUID_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    private const HIDDEN = 'cn=hidden,dc=example,dc=com';

    private ReadBackendInterface $backend;

    private SyncResultProjector $projector;

    /**
     * @var list<Entry>
     */
    private array $stored = [];

    private ?SearchRequest $searched = null;

    private ?SearchLimits $searchedWithin = null;

    private ?bool $searchedWithDerived = null;

    protected function setUp(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls = new ControlBag(),
                ?SearchLimits $limits = null,
                ?PageSlice $slice = null,
                bool $withDerived = true,
            ): EntryStream {
                $this->searched = $request;
                $this->searchedWithin = $limits;
                $this->searchedWithDerived = $withDerived;

                return EntryStream::of($this->stream(...$this->stored));
            });
        $this->backend = $backend;

        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->method('isEntryVisible')
            ->willReturnCallback(static fn(
                TokenInterface $token,
                Entry $entry,
            ): bool => $entry->getDn()->toString() !== self::HIDDEN);
        $this->projector = new SyncResultProjector(
            accessControl: $accessControl,
            filterEvaluator: $this->createStub(FilterEvaluatorInterface::class),
            schema: SchemaResource::Core->load(),
            linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
        );
    }

    public function test_every_visible_entry_with_a_uuid_is_sent(): void
    {
        $this->stored = [
            $this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID_A,
            ),
            $this->entry(
                self::HIDDEN,
                self::UUID_B,
            ),
            Entry::create(
                'cn=no-uuid,dc=example,dc=com',
                ['cn' => 'no-uuid'],
            ),
            $this->entry(
                'cn=b,dc=example,dc=com',
                self::UUID_B,
            ),
        ];

        self::assertSame(
            [
                self::UUID_A,
                self::UUID_B,
            ],
            array_map(
                static fn(SyncResult $result): string => $result->control->decodedUuid(),
                $this->refresh(),
            ),
        );
    }

    public function test_entries_are_read_without_the_attributes_computed_per_read(): void
    {
        $this->refresh();

        self::assertFalse($this->searchedWithDerived);
    }

    public function test_entries_are_read_past_the_servers_lookthrough_and_time_limits(): void
    {
        $this->refresh(new SearchLimits(
            maxSearchTimeLimit: 120,
            maxSearchLookthrough: 5000,
        ));

        self::assertSame(
            [
                0,
                0,
            ],
            [
                $this->searchedWithin?->maxSearchLookthrough(),
                $this->searchedWithin?->maxSearchTimeLimit(),
            ],
        );
    }

    public function test_a_selection_is_read_with_the_entry_uuid(): void
    {
        $this->refresh(
            new SearchLimits(),
            'cn',
        );

        self::assertSame(
            [
                'cn',
                'entryUUID',
            ],
            array_map(
                static fn(Attribute $attribute): string => $attribute->getDescription(),
                $this->searched?->getAttributes() ?? [],
            ),
        );
    }

    /**
     * @return list<SyncResult>
     */
    private function refresh(
        SearchLimits $limits = new SearchLimits(),
        string ...$attributes,
    ): array {
        $subject = new SyncRefresher(
            $this->backend,
            $this->projector,
            $limits,
        );

        return iterator_to_array(
            $subject->refresh(
                (new SearchRequest(
                    Filters::present('objectClass'),
                    ...$attributes,
                ))->base('dc=example,dc=com'),
                new ControlBag(),
                $this->createStub(TokenInterface::class),
            ),
            false,
        );
    }

    private function entry(
        string $dn,
        string $uuid,
    ): Entry {
        return Entry::create(
            $dn,
            [
                'cn' => 'x',
                'entryUUID' => $uuid,
            ],
        );
    }

    /**
     * @return Generator<int, Entry, mixed, ?FetchedBatch>
     */
    private function stream(Entry ...$entries): Generator
    {
        foreach ($entries as $entry) {
            yield $entry;
        }

        return null;
    }
}
