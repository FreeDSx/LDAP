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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\OrFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\TimeLimitExceededException;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class StorageReadBackendTest extends TestCase
{
    use ServerContainerTrait;

    private StorageReadBackend $subject;

    private Entry $alice;

    private Entry $bob;

    private Entry $base;

    protected function setUp(): void
    {
        $this->base = new Entry(
            new Dn('dc=example,dc=com'),
            new Attribute('dc', 'example'),
            new Attribute('objectClass', 'dcObject'),
        );
        $this->alice = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('objectClass', 'person'),
            new Attribute('cn', 'Alice'),
            new Attribute('userPassword', 'secret'),
        );
        $this->bob = new Entry(
            new Dn('cn=Bob,ou=People,dc=example,dc=com'),
            new Attribute('objectClass', 'person'),
            new Attribute('cn', 'Bob'),
        );

        $this->subject = $this->backendFor(EntryFixture::inMemoryStorage(
            $this->base,
            $this->alice,
            $this->bob,
        ));
    }

    public function test_get_returns_entry_by_dn(): void
    {
        $entry = $this->subject->get(new Dn('cn=Alice,dc=example,dc=com'));

        self::assertNotNull($entry);
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            $entry->getDn()->toString(),
        );
    }

    public function test_get_is_case_insensitive(): void
    {
        $entry = $this->subject->get(new Dn('CN=ALICE,DC=EXAMPLE,DC=COM'));

        self::assertNotNull($entry);
    }

    public function test_get_returns_null_for_missing_dn(): void
    {
        self::assertNull($this->subject->get(new Dn('cn=Charlie,dc=example,dc=com')));
    }

    public function test_search_base_scope_returns_only_base(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useBaseScope();
        $entries = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        self::assertCount(
            1,
            $entries,
        );
        self::assertSame(
            'dc=example,dc=com',
            array_values($entries)[0]->getDn()->toString(),
        );
    }

    /**
     * @return iterable<string, array{string, SubentryVisibility, int}>
     */
    public static function baseScopeVisibility(): iterable
    {
        yield 'an entry with subentries only' => [
            'dc=example,dc=com',
            SubentryVisibility::Only,
            0,
        ];
        yield 'an entry with subentries hidden' => [
            'dc=example,dc=com',
            SubentryVisibility::Hide,
            1,
        ];
        yield 'a subentry with subentries hidden' => [
            'cn=policy,dc=example,dc=com',
            SubentryVisibility::Hide,
            0,
        ];
        yield 'a subentry with subentries only' => [
            'cn=policy,dc=example,dc=com',
            SubentryVisibility::Only,
            1,
        ];
        yield 'a subentry with both visible' => [
            'cn=policy,dc=example,dc=com',
            SubentryVisibility::All,
            1,
        ];
    }

    #[DataProvider('baseScopeVisibility')]
    public function test_a_base_scope_search_returns_only_an_entry_its_visibility_selects(
        string $baseDn,
        SubentryVisibility $visibility,
        int $expected,
    ): void {
        $subject = $this->backendFor(EntryFixture::inMemoryStorage(
            $this->base,
            new Entry(
                new Dn('cn=policy,dc=example,dc=com'),
                new Attribute('objectClass', 'top', 'subentry'),
                new Attribute('cn', 'policy'),
            ),
        ));
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base($baseDn)
            ->useBaseScope();

        self::assertCount(
            $expected,
            iterator_to_array($subject->search($request, $visibility)->entries()),
        );
    }

    public function test_search_single_level_returns_direct_children(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSingleLevelScope();
        $entries = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        // Only alice is a direct child of dc=example,dc=com; bob is under ou=People
        self::assertCount(
            1,
            $entries,
        );
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            array_values($entries)[0]->getDn()->toString(),
        );
    }

    public function test_search_subtree_returns_base_and_all_descendants(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
        $entries = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        $entryDNs = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $entries,
        );

        self::assertContains(
            'dc=example,dc=com',
            $entryDNs,
        );
        self::assertContains(
            'cn=Alice,dc=example,dc=com',
            $entryDNs,
        );
        self::assertContains(
            'cn=Bob,ou=People,dc=example,dc=com',
            $entryDNs,
        );
        self::assertCount(
            3,
            $entries,
        );
    }

    public function test_search_base_scope_throws_no_such_object_when_base_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Missing,dc=example,dc=com')
            ->useBaseScope();
        $this->subject->search($request, SubentryVisibility::All);
    }

    public function test_search_single_level_throws_no_such_object_when_base_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Missing,dc=example,dc=com')
            ->useSingleLevelScope();
        $this->subject->search($request, SubentryVisibility::All);
    }

    public function test_search_subtree_throws_no_such_object_when_base_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Missing,dc=example,dc=com')
            ->useSubtreeScope();
        $this->subject->search($request, SubentryVisibility::All);
    }

    public function test_an_absolute_false_search_returns_nothing_without_listing_storage(): void
    {
        $lister = $this->createMock(ListEntryInterface::class);
        $lister->expects(self::never())
            ->method('list');
        $request = (new SearchRequest(new OrFilter()))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        $stream = $this->backendOver($lister)->search(
            $request,
            SubentryVisibility::All,
        );

        self::assertSame(
            [],
            iterator_to_array($stream->entries()),
        );
    }

    public function test_an_absolute_false_search_still_needs_its_base_to_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $request = (new SearchRequest(new OrFilter()))
            ->base('cn=Missing,dc=example,dc=com')
            ->useSubtreeScope();
        $this->subject->search(
            $request,
            SubentryVisibility::All,
        );
    }

    public function test_an_absolute_false_search_still_refuses_a_range_it_cannot_serve(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $request = (new SearchRequest(
            new OrFilter(),
            'cn;range=0-5',
        ))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
        $this->subject->search(
            $request,
            SubentryVisibility::All,
        );
    }

    public function test_search_converts_time_limit_exception_to_operation_exception(): void
    {
        $lister = $this->createMock(ListEntryInterface::class);
        $lister->method('list')->willReturn(
            EntryStream::of($this->makeTimeLimitStream()),
        );

        $subject = $this->backendOver($lister);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSingleLevelScope();
        iterator_to_array($subject->search($request, SubentryVisibility::All)->entries());
    }

    public function test_search_trips_lookthrough_limit_when_examined_exceeds_cap(): void
    {
        $subject = $this->backendFor(
            EntryFixture::inMemoryStorage(
                $this->base,
                $this->alice,
                $this->bob,
            ),
            self::unvalidatedWith(new SearchLimitSettings(maxSearchLookthrough: 2)),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
        iterator_to_array($subject->search($request, SubentryVisibility::All)->entries());
    }

    public function test_search_does_not_trip_lookthrough_limit_within_cap(): void
    {
        $subject = $this->backendFor(
            EntryFixture::inMemoryStorage(
                $this->base,
                $this->alice,
                $this->bob,
            ),
            self::unvalidatedWith(new SearchLimitSettings(maxSearchLookthrough: 100)),
        );

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        self::assertCount(
            3,
            iterator_to_array($subject->search($request, SubentryVisibility::All)->entries()),
        );
    }

    public function test_search_returns_alias_base_when_base_deref_requested(): void
    {
        $subject = $this->aliasBackend();

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=ref,dc=example,dc=com')
            ->useBaseScope()
            ->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT);
        $entries = iterator_to_array($subject->search($request, SubentryVisibility::All)->entries());

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=ref,dc=example,dc=com',
            array_values($entries)[0]->getDn()->toString(),
        );
    }

    public function test_search_returns_alias_base_when_deref_never(): void
    {
        $subject = $this->aliasBackend();

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=ref,dc=example,dc=com')
            ->useBaseScope()
            ->setDereferenceAliases(SearchRequest::DEREF_NEVER);
        $entries = iterator_to_array($subject->search($request, SubentryVisibility::All)->entries());

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=ref,dc=example,dc=com',
            array_values($entries)[0]->getDn()->toString(),
        );
    }

    /**
     * A deliberate deviation from RFC 4511 4.5.1.3, which has an alias found in scope replaced by the entry it names
     * and the search continued in that entry's subtree.
     *
     * Implementing full search dereferencing is not practical, but we shouldn't fail a search when any alias shows up
     * in it. This seems like reasonable behavior, though it's different from what the RFC specifies. But other
     * implementations already handle aliases in different ways.
     */
    public function test_search_returns_alias_in_subtree_when_in_search_deref_requested(): void
    {
        $subject = $this->aliasBackend();

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->setDereferenceAliases(SearchRequest::DEREF_IN_SEARCHING);
        $entryDNs = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            array_values(iterator_to_array($subject->search($request, SubentryVisibility::All)->entries())),
        );

        self::assertContains('cn=ref,dc=example,dc=com', $entryDNs);
    }

    public function test_search_returns_alias_in_subtree_when_deref_never(): void
    {
        $subject = $this->aliasBackend();

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->setDereferenceAliases(SearchRequest::DEREF_NEVER);
        $entryDNs = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array($subject->search($request, SubentryVisibility::All)->entries()),
        );

        self::assertContains(
            'cn=ref,dc=example,dc=com',
            $entryDNs,
        );
    }

    public function test_search_succeeds_with_deref_always_when_no_aliases_present(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->setDereferenceAliases(SearchRequest::DEREF_ALWAYS);

        self::assertCount(
            3,
            iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries()),
        );
    }

    #[DataProvider('provideMaxSearchTimeLimitCases')]
    public function test_max_search_time_limit_computes_effective_time_limit(
        int $serverMax,
        int $requestLimit,
        int $expectedLimit,
    ): void {
        $capturedOptions = null;

        $lister = $this->createMock(ListEntryInterface::class);
        $lister
            ->method('list')
            ->willReturnCallback(function (StorageListOptions $opts) use (&$capturedOptions): EntryStream {
                $capturedOptions = $opts;

                return EntryStream::of($this->makeGenerator());
            });
        assert($serverMax >= 0);

        $subject = $this->backendOver(
            $lister,
            self::unvalidatedWith(new SearchLimitSettings(maxSearchTimeLimit: $serverMax)),
        );

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSingleLevelScope()
            ->timeLimit($requestLimit);

        $before = microtime(true);
        iterator_to_array($subject->search($request, SubentryVisibility::All)->entries());
        $after = microtime(true);

        self::assertNotNull($capturedOptions?->bounds->deadline);
        self::assertGreaterThanOrEqual(
            $before + $expectedLimit,
            $capturedOptions->bounds->deadline,
        );
        self::assertLessThanOrEqual(
            $after + $expectedLimit,
            $capturedOptions->bounds->deadline,
        );
    }

    /**
     * @return array<string, array{int, int, int}>
     */
    public static function provideMaxSearchTimeLimitCases(): array
    {
        return [
            'server cap applies when client requests no limit' => [5, 0, 5],
            'server cap overrides when client exceeds it'      => [5, 10, 5],
            'client limit used when below server max'          => [5, 3, 3],
            'no server cap preserves client limit'             => [0, 10, 10],
        ];
    }

    public function test_search_with_plus_includes_has_subordinates(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->select('+');

        $results = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        foreach ($results as $entry) {
            self::assertNotNull(
                $entry->get('hasSubordinates'),
                "Entry {$entry->getDn()->toString()} is missing hasSubordinates.",
            );
        }
    }

    public function test_search_with_has_subordinates_by_name_includes_it(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->select('hasSubordinates');

        $results = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        foreach ($results as $entry) {
            self::assertNotNull(
                $entry->get('hasSubordinates'),
                "Entry {$entry->getDn()->toString()} is missing hasSubordinates.",
            );
        }
    }

    public function test_search_without_plus_does_not_include_has_subordinates(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->select('cn');

        $results = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        foreach ($results as $entry) {
            self::assertNull(
                $entry->get('hasSubordinates'),
                "Entry {$entry->getDn()->toString()} must not have hasSubordinates injected.",
            );
        }
    }

    public function test_a_search_without_derived_attributes_leaves_them_out_of_a_plus_selection(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope()
            ->select(
                '*',
                '+',
            );

        self::assertEquals(
            [
                'dc=example,dc=com' => [],
                'cn=Alice,dc=example,dc=com' => [],
                'cn=Bob,ou=People,dc=example,dc=com' => [],
            ],
            $this->derivedNamesByDn($this->subject->search(
                $request,
                SubentryVisibility::All,
                read: new SearchReadOptions(attributes: SearchAttributes::Stored),
            )),
        );
    }

    public function test_a_base_scope_search_without_derived_attributes_leaves_them_out_of_a_plus_selection(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useBaseScope()
            ->select(
                '*',
                '+',
            );

        self::assertSame(
            ['dc=example,dc=com' => []],
            $this->derivedNamesByDn($this->subject->search(
                $request,
                SubentryVisibility::All,
                read: new SearchReadOptions(attributes: SearchAttributes::Stored),
            )),
        );
    }

    public function test_the_absolute_false_counts_nothing(): void
    {
        $request = (new SearchRequest(new OrFilter()))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        self::assertSame(
            0,
            $this->subject->countMatches(
                $request,
                SubentryVisibility::All,
            ),
        );
    }

    public function test_the_absolute_false_counts_nothing_ahead_of_a_typedown(): void
    {
        $request = (new SearchRequest(new OrFilter()))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        self::assertSame(
            0,
            $this->subject->countAhead(
                $request,
                SubentryVisibility::All,
                new ControlBag(new SortingControl(SortKey::ascending('cn'))),
                'alice',
            ),
        );
    }

    public function test_search_has_subordinates_is_true_for_parent(): void
    {
        // dc=example,dc=com has Alice as a child.
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useBaseScope()
            ->select('+');

        $results = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        self::assertCount(1, $results);
        self::assertSame(
            'TRUE',
            $results[0]->get('hasSubordinates')?->getValues()[0],
        );
    }

    public function test_search_has_subordinates_is_false_for_leaf(): void
    {
        // Alice has no children.
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Alice,dc=example,dc=com')
            ->useBaseScope()
            ->select('+');

        $results = iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        self::assertCount(1, $results);
        self::assertSame(
            'FALSE',
            $results[0]->get('hasSubordinates')?->getValues()[0],
        );
    }

    public function test_search_has_subordinates_does_not_mutate_stored_entry(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('dc=example,dc=com')
            ->useBaseScope()
            ->select('+');

        iterator_to_array($this->subject->search($request, SubentryVisibility::All)->entries());

        // Read the stored entry directly — hasSubordinates must not be persisted.
        $stored = $this->subject->get(new Dn('dc=example,dc=com'));

        self::assertNull($stored?->get('hasSubordinates'));
    }

    public function test_no_such_object_on_search_base_carries_matched_dn(): void
    {
        // dc=example,dc=com exists; cn=Missing does not — matchedDn should be dc=example,dc=com
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Missing,dc=example,dc=com')
            ->useBaseScope();

        try {
            $this->subject->search($request, SubentryVisibility::All);
            self::fail('Expected OperationException was not thrown.');
        } catch (OperationException $e) {
            self::assertSame(
                'dc=example,dc=com',
                $e->getMatchedDn()?->toString(),
            );
        }
    }

    public function test_no_such_object_on_search_subtree_carries_matched_dn(): void
    {
        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Missing,dc=example,dc=com')
            ->useSubtreeScope();

        try {
            $this->subject->search($request, SubentryVisibility::All);
            self::fail('Expected OperationException was not thrown.');
        } catch (OperationException $e) {
            self::assertSame(
                'dc=example,dc=com',
                $e->getMatchedDn()?->toString(),
            );
        }
    }

    public function test_it_gets_an_entry_that_exists_or_fails(): void
    {
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            $this->subject->getOrFail(new Dn('cn=Alice,dc=example,dc=com'))->getDn()->toString(),
        );
    }

    public function test_getting_a_missing_entry_answers_no_such_object_carrying_the_matched_dn(): void
    {
        try {
            $this->subject->getOrFail(new Dn('cn=Nobody,dc=example,dc=com'));
            self::fail('Expected OperationException was not thrown.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::NO_SUCH_OBJECT,
                $e->getCode(),
            );
            self::assertSame(
                'dc=example,dc=com',
                $e->getMatchedDn()?->toString(),
            );
        }
    }

    public function test_compare_answers_true_for_a_matching_value(): void
    {
        self::assertTrue($this->subject->compare(
            $this->alice,
            new EqualityFilter('cn', 'Alice'),
        ));
    }

    public function test_compare_answers_false_for_a_differing_value(): void
    {
        self::assertFalse($this->subject->compare(
            $this->alice,
            new EqualityFilter('cn', 'Nobody'),
        ));
    }

    /**
     * A defined type the entry lacks is False rather than Undefined, so it keeps answering compareFalse.
     */
    public function test_compare_answers_false_when_the_entry_lacks_the_attribute(): void
    {
        self::assertFalse($this->subject->compare(
            $this->alice,
            new EqualityFilter('description', 'anything'),
        ));
    }

    public function test_compare_refuses_an_unrecognized_attribute_type(): void
    {
        $subject = $this->backendFor(
            EntryFixture::inMemoryStorage($this->alice),
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $subject->compare(
            $this->alice,
            new EqualityFilter('shoeSize', '9'),
        );
    }

    public function test_compare_answers_an_unrecognized_attribute_type_by_its_octets_outside_strict(): void
    {
        $entry = new Entry(
            new Dn('cn=Carol,dc=example,dc=com'),
            new Attribute(
                'objectClass',
                'person',
            ),
            new Attribute(
                'cn',
                'Carol',
            ),
            new Attribute(
                'shoeSize',
                'Nine',
            ),
        );
        $subject = $this->backendFor(
            EntryFixture::inMemoryStorage($entry),
            TestServerOptions::validatedCore(SchemaValidationMode::Lenient),
        );

        self::assertSame(
            [true, false],
            [
                $subject->compare(
                    $entry,
                    new EqualityFilter(
                        'shoeSize',
                        'Nine',
                    ),
                ),
                $subject->compare(
                    $entry,
                    new EqualityFilter(
                        'shoeSize',
                        'nine',
                    ),
                ),
            ],
        );
    }

    /**
     * The Country String syntax admits exactly two printable characters, so a longer value cannot be asserted.
     */
    public function test_compare_refuses_an_assertion_value_the_syntax_rejects(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_ATTRIBUTE_SYNTAX);

        $this->subject->compare(
            $this->alice,
            new EqualityFilter('c', 'UnitedStates'),
        );
    }

    public function test_no_such_object_with_no_existing_ancestor_has_null_matched_dn(): void
    {
        $backend = $this->backendFor(EntryFixture::inMemoryStorage());

        $request = (new SearchRequest(new PresentFilter('objectClass')))
            ->base('cn=Missing,dc=example,dc=com')
            ->useBaseScope();

        try {
            $backend->search($request, SubentryVisibility::All);
            self::fail('Expected OperationException was not thrown.');
        } catch (OperationException $e) {
            self::assertNull($e->getMatchedDn());
        }
    }

    /**
     * Validation is opted into by the tests that assert on it, rather than applied to every fixture here.
     */
    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidatedCore();
    }

    /**
     * The attributes computed per read that each entry carries, keyed by its DN.
     *
     * @return array<string, list<string>>
     */
    private function derivedNamesByDn(EntryStream $stream): array
    {
        $names = [];

        foreach ($stream->entries() as $entry) {
            $names[$entry->getDn()->toString()] = array_values(array_filter(
                [
                    'entryDN',
                    'hasSubordinates',
                    'subschemaSubentry',
                ],
                static fn(string $name): bool => $entry->has($name),
            ));
        }

        return $names;
    }

    /**
     * A backend whose listing is faked but whose reads are real, so only the streaming under test is stubbed.
     */
    private function backendOver(
        ListEntryInterface $lister,
        ?ServerOptions $options = null,
    ): StorageReadBackend {
        return $this->fromContainer(
            StorageReadBackend::class,
            [
                InMemoryStorage::class => EntryFixture::inMemoryStorage($this->base),
                ListEntryInterface::class => $lister,
            ],
            $options,
        );
    }

    private static function unvalidatedWith(SearchLimitSettings $limits): ServerOptions
    {
        $options = TestServerOptions::unvalidatedCore();
        $options->getInitialSettings()->setSearchLimits($limits);

        return $options;
    }

    private function aliasBackend(): StorageReadBackend
    {
        return $this->backendFor(EntryFixture::inMemoryStorage(
            $this->base,
            $this->alice,
            new Entry(
                new Dn('cn=ref,dc=example,dc=com'),
                new Attribute('objectClass', 'alias'),
                new Attribute('aliasedObjectName', 'cn=Alice,dc=example,dc=com'),
            ),
        ));
    }

    /**
     * @return Generator<int, Entry, mixed, ?FetchedBatch>
     */
    private function makeTimeLimitStream(): Generator
    {
        yield new Entry(new Dn('dc=example,dc=com'));

        throw new TimeLimitExceededException();
    }

    /**
     * @return Generator<int, Entry, mixed, ?FetchedBatch>
     */
    private function makeGenerator(Entry ...$entries): Generator
    {
        foreach ($entries as $entry) {
            yield $entry;
        }

        return null;
    }
}
