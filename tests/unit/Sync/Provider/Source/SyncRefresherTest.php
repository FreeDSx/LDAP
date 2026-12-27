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
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBase;
use FreeDSx\Ldap\Sync\Provider\Source\SyncChanges;
use FreeDSx\Ldap\Sync\Provider\Source\SyncRefresher;
use Generator;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Sync\SyncQueryFixture;

final class SyncRefresherTest extends TestCase
{
    use ServerContainerTrait;

    private const UUID_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const UUID_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    private const HIDDEN = 'cn=hidden,dc=example,dc=com';

    private ReadBackendInterface $backend;

    private SyncResultProjector $projector;

    private InMemoryChangeJournal $journal;

    private SyncChanges $changes;

    /**
     * @var list<Entry>
     */
    private array $stored = [];

    private ?SearchRequest $searched = null;

    private ?SearchLimits $searchedWithin = null;

    private ?SearchAttributes $searchedAttributes = null;

    protected function setUp(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls = new ControlBag(),
                SearchReadOptions $read = new SearchReadOptions(),
            ): EntryStream {
                $this->searched = $request;
                $this->searchedWithin = $read->limits;
                $this->searchedAttributes = $read->attributes;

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
        $accessControl
            ->method('authorizeOperation')
            ->willThrowException(new AccessDeniedException('hide-people'));
        $filterEvaluator = $this->createStub(FilterEvaluatorInterface::class);
        $filterEvaluator
            ->method('evaluate')
            ->willReturn(true);
        $this->projector = new SyncResultProjector(
            accessControl: $accessControl,
            filterEvaluator: $filterEvaluator,
            linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
        );

        $entries = $this->createStub(ReadEntryInterface::class);
        $entries
            ->method('findByUuid')
            ->willReturnCallback(fn(string $uuid): ?Entry => $uuid === self::UUID_A
                ? $this->entry(
                    'cn=a,dc=example,dc=com',
                    self::UUID_A,
                )
                : null);
        $this->journal = new InMemoryChangeJournal();
        $this->changes = new SyncChanges(
            entries: $entries,
            projector: $this->projector,
            stream: new ChangeStream($this->journal),
            linked: $this->fromContainer(LinkedAttributes::class),
        );
    }

    public function test_a_refresh_since_a_cookie_sends_its_changes_as_responses_to_the_search(): void
    {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::Modify,
            dn: new Dn('cn=a,dc=example,dc=com'),
            entryUuid: self::UUID_A,
            authzId: AuthzId::anonymous(),
        ));
        $request = (new SearchRequest(Filters::present('objectClass')))->base('dc=example,dc=com');

        $responses = iterator_to_array(
            $this->subject()->refreshSince(
                0,
                1,
                SyncQueryFixture::faithful(
                    ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
                    SyncBase::root(),
                    $request,
                    BindToken::fromDn('cn=user,dc=example,dc=com'),
                    7,
                ),
                ReadDeadline::after(
                    0,
                    new SystemClock(),
                ),
            ),
            false,
        );

        self::assertSame(
            [
                1,
                7,
                SyncStateControl::STATE_ADD,
            ],
            [
                count($responses),
                $responses[0]->getMessageId(),
                $responses[0]->controls()->getByClass(SyncStateControl::class)?->getState(),
            ],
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

    public function test_a_node_is_refused_a_refresh_that_found_only_hidden_entries_naming_the_rule(): void
    {
        $this->storeOnlyHidden();

        try {
            $this->refreshAs(NodeFixture::token(NodeFixture::entry()));
        } catch (AccessDeniedException $e) {
            self::assertSame(
                [
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    'hide-people',
                ],
                [
                    $e->getCode(),
                    AccessDeniedException::ruleBehind($e),
                ],
            );

            return;
        }

        self::fail('The refresh was not refused.');
    }

    public function test_a_node_is_refused_when_the_only_visible_entry_found_before_a_hidden_one_cannot_be_sent(): void
    {
        $this->stored = [
            Entry::create(
                'cn=no-uuid,dc=example,dc=com',
                ['cn' => 'no-uuid'],
            ),
            $this->entry(
                self::HIDDEN,
                self::UUID_B,
            ),
        ];

        $this->expectException(AccessDeniedException::class);

        $this->refreshAs(NodeFixture::token(NodeFixture::entry()));
    }

    public function test_any_other_identity_is_sent_an_empty_refresh_when_it_found_only_hidden_entries(): void
    {
        $this->storeOnlyHidden();

        self::assertSame(
            [],
            $this->refresh(),
        );
    }

    public function test_a_node_is_sent_an_empty_refresh_when_it_found_nothing(): void
    {
        self::assertSame(
            [],
            $this->refreshAs(NodeFixture::token(NodeFixture::entry())),
        );
    }

    public function test_a_node_is_sent_the_visible_entries_of_a_refresh_that_found_a_hidden_one_first(): void
    {
        $this->storeOnlyHidden();
        $this->stored[] = $this->entry(
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );

        self::assertCount(
            1,
            $this->refreshAs(NodeFixture::token(NodeFixture::entry())),
        );
    }

    public function test_entries_are_read_without_the_attributes_computed_per_read(): void
    {
        $this->refresh();

        self::assertSame(
            SearchAttributes::Stored,
            $this->searchedAttributes,
        );
    }

    public function test_a_full_refresh_ignores_the_servers_size_time_and_lookthrough_limits(): void
    {
        $this->refresh(new SearchLimits(
            maxSearchSize: 3,
            maxSearchTimeLimit: 120,
            maxSearchLookthrough: 5000,
        ));

        self::assertSame(
            [
                0,
                0,
                0,
            ],
            [
                $this->searchedWithin?->maxSearchSize(),
                $this->searchedWithin?->maxSearchTimeLimit(),
                $this->searchedWithin?->maxSearchLookthrough(),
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
        return $this->refreshAs(
            BindToken::fromDn('cn=user,dc=example,dc=com'),
            $limits,
            ...$attributes,
        );
    }

    private function storeOnlyHidden(): void
    {
        $this->stored = [$this->entry(
            self::HIDDEN,
            self::UUID_B,
        )];
    }

    /**
     * @return list<SyncResult>
     */
    private function refreshAs(
        TokenInterface $token,
        SearchLimits $limits = new SearchLimits(),
        string ...$attributes,
    ): array {
        $request = (new SearchRequest(
            Filters::present('objectClass'),
            ...$attributes,
        ))->base('dc=example,dc=com');

        return iterator_to_array(
            $this->subject($limits)->refresh(
                SyncQueryFixture::faithful(
                    ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
                    SyncBase::root(),
                    $request,
                    $token,
                    1,
                ),
                new ControlBag(),
            ),
            false,
        );
    }

    private function subject(SearchLimits $limits = new SearchLimits()): SyncRefresher
    {
        return new SyncRefresher(
            $this->backend,
            $this->projector,
            $this->changes,
            $limits,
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
