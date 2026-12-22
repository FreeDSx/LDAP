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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Search;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Search\StorageListOptionsFactory;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class StorageListOptionsFactoryTest extends TestCase
{
    use ServerContainerTrait;

    private StorageListOptionsFactory $subject;

    private SearchRequest $request;

    protected function setUp(): void
    {
        $this->subject = $this->fromContainer(StorageListOptionsFactory::class);
        $this->request = new SearchRequest(Filters::present('objectClass'));
    }

    public function test_a_root_scoped_list_excludes_the_reserved_configuration_contexts(): void
    {
        $options = $this->subject->make(
            $this->request,
            new Dn(''),
            new ControlBag(),
            SubentryVisibility::All,
        );

        self::assertSame(
            [
                ConfigDn::Root->value,
                ConfigDn::Shared->value,
            ],
            array_map(
                static fn(Dn $suffix): string => $suffix->toString(),
                $options->scope->excludedSuffixes,
            ),
        );
    }

    public function test_a_list_within_a_user_context_excludes_nothing(): void
    {
        $options = $this->subject->make(
            $this->request,
            new Dn('dc=foo,dc=bar'),
            new ControlBag(),
            SubentryVisibility::All,
        );

        self::assertSame(
            [],
            $options->scope->excludedSuffixes,
        );
    }

    public function test_limits_naming_no_linked_value_cap_read_to_the_default_one(): void
    {
        self::assertSame(
            EntryProjection::DEFAULT_LINK_CAP,
            $this->subject->projectionFor(
                $this->request,
                read: new SearchReadOptions(limits: new SearchLimits()),
            )->linkCap,
        );
    }

    public function test_a_linked_value_cap_of_zero_reads_every_value(): void
    {
        self::assertNull(
            $this->subject->projectionFor(
                $this->request,
                read: new SearchReadOptions(limits: new SearchLimits(maxLinkedValues: 0)),
            )->linkCap,
        );
    }

    public function test_a_named_linked_value_cap_bounds_the_read(): void
    {
        self::assertSame(
            250,
            $this->subject->projectionFor(
                $this->request,
                read: new SearchReadOptions(limits: new SearchLimits(maxLinkedValues: 250)),
            )->linkCap,
        );
    }

    public function test_the_projection_materializes_what_the_request_names_and_its_filter_reads(): void
    {
        $request = (new SearchRequest(Filters::equal('sn', 'x')))->setAttributes('cn');

        self::assertEqualsCanonicalizing(
            [
                'cn',
                'commonname',
                'sn',
                'surname',
            ],
            $this->subject->projectionFor($request)->attributes,
        );
    }

    public function test_a_dn_only_read_keeps_filter_attributes_until_a_match_is_confirmed(): void
    {
        $options = $this->subject->make(
            $this->request->setAttributes(SearchRequest::ATTRIBUTES_NONE),
            new Dn('dc=foo,dc=bar'),
            new ControlBag(),
            SubentryVisibility::All,
            new SearchReadOptions(attributes: SearchAttributes::DNsOnly),
        );

        self::assertSame(
            ['objectclass'],
            $options->projection->attributes,
        );
        self::assertSame(
            [],
            $options->forMatches()->projection->attributes,
        );
    }

    public function test_requesting_no_attributes_alone_keeps_filter_values_for_admission(): void
    {
        $options = $this->make($this->request->setAttributes(SearchRequest::ATTRIBUTES_NONE));

        self::assertSame(
            ['objectclass'],
            $options->forMatches()->projection->attributes,
        );
    }

    public function test_a_vlv_typedown_materializes_its_primary_sort_key(): void
    {
        $request = (new SearchRequest(Filters::equal(
            'cn',
            'x',
        )))->setAttributes(SearchRequest::ATTRIBUTES_NONE);

        self::assertEqualsCanonicalizing(
            [
                'cn',
                'commonname',
                'sn',
                'surname',
            ],
            $this->subject->projectionFor(
                $request,
                $this->typedownOn('sn'),
            )->attributes,
        );
    }

    public function test_a_sort_alone_materializes_nothing_more(): void
    {
        $request = (new SearchRequest(Filters::equal(
            'cn',
            'x',
        )))->setAttributes(SearchRequest::ATTRIBUTES_NONE);

        self::assertEqualsCanonicalizing(
            [
                'cn',
                'commonname',
            ],
            $this->subject->projectionFor(
                $request,
                new ControlBag(new SortingControl(SortKey::descending('sn'))),
            )->attributes,
        );
    }

    public function test_a_vlv_typedown_reads_the_backlink_it_sorts_on(): void
    {
        self::assertSame(
            ['memberof'],
            $this->subject->projectionFor(
                $this->request->setAttributes(SearchRequest::ATTRIBUTES_NONE),
                $this->typedownOn('memberOf'),
            )->backlinks,
        );
    }

    public function test_a_filter_naming_a_supertype_materializes_every_attribute(): void
    {
        $request = (new SearchRequest(Filters::equal('name', 'x')))->setAttributes(SearchRequest::ATTRIBUTES_NONE);

        self::assertNull($this->subject->projectionFor($request)->attributes);
    }

    public function test_the_projection_asks_for_has_subordinates_when_the_request_names_it(): void
    {
        $request = $this->request->setAttributes('hasSubordinates');

        self::assertTrue($this->subject->projectionFor($request)->withHasSubordinates);
    }

    public function test_the_projection_does_not_ask_for_has_subordinates_when_the_request_omits_it(): void
    {
        self::assertFalse($this->subject->projectionFor($this->request)->withHasSubordinates);
    }

    public function test_the_projection_reads_the_backlinks_the_request_selects(): void
    {
        $request = $this->request->setAttributes(
            'cn',
            'memberOf',
        );

        self::assertSame(
            ['memberof'],
            $this->subject->projectionFor($request)->backlinks,
        );
    }

    public function test_a_range_on_a_tagged_description_is_asked_of_that_description(): void
    {
        $request = $this->request->setAttributes(
            'Member;Lang-EN;range=0-9',
            'member;range=0-4',
        );

        self::assertSame(
            [
                'member;lang-en',
                'member',
            ],
            array_keys($this->subject->projectionFor($request)->windows),
        );
    }

    public function test_a_range_on_a_tagged_backlink_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->projectionFor($this->request->setAttributes('memberOf;lang-en;range=0-1'));
    }

    public function test_the_projection_reads_no_backlink_the_request_leaves_out(): void
    {
        self::assertSame(
            [],
            $this->subject->projectionFor($this->request->setAttributes('cn'))->backlinks,
        );
    }

    public function test_the_scope_carries_the_base_depth_and_subentry_visibility(): void
    {
        $scope = $this->make(
            $this->request->useSubtreeScope(),
            subentries: SubentryVisibility::Hide,
        )->scope;

        self::assertSame(
            'dc=foo,dc=bar',
            $scope->baseDn->toString(),
        );
        self::assertTrue($scope->subtree);
        self::assertSame(
            SubentryVisibility::Hide,
            $scope->subentries,
        );
    }

    public function test_a_slice_deadline_bounds_the_read_over_the_time_limit(): void
    {
        $deadline = microtime(true) + 5.0;

        self::assertSame(
            $deadline,
            $this->make(
                $this->request->timeLimit(60),
                slice: new PageSlice(
                    limit: 10,
                    deadline: $deadline,
                ),
            )->bounds->deadline,
        );
    }

    public function test_a_slice_without_a_deadline_falls_back_to_the_time_limit(): void
    {
        $before = microtime(true);
        $deadline = $this->make(
            $this->request->timeLimit(60),
            slice: new PageSlice(limit: 10),
        )->bounds->deadline;

        self::assertNotNull($deadline);
        self::assertGreaterThanOrEqual(
            $before + 60,
            $deadline,
        );
    }

    public function test_the_bounds_carry_the_lookthrough_limit_and_slice(): void
    {
        $bounds = $this->make(
            $this->request,
            limits: new SearchLimits(maxSearchLookthrough: 42),
            slice: new PageSlice(limit: 7),
        )->bounds;

        self::assertSame(
            42,
            $bounds->lookthroughLimit,
        );
        self::assertSame(
            7,
            $bounds->limit(),
        );
    }

    public function test_a_read_without_a_size_hint_ignores_both_size_limits_for_its_first_batch(): void
    {
        $options = $this->subject->make(
            $this->request->sizeLimit(2),
            new Dn('dc=foo,dc=bar'),
            new ControlBag(),
            SubentryVisibility::All,
            new SearchReadOptions(
                limits: new SearchLimits(maxSearchSize: 3),
                withSizeHint: false,
            ),
        );

        self::assertSame(
            1000,
            $options->bounds->firstBatchSize(1000),
        );
    }

    #[DataProvider('searchSizes')]
    public function test_the_first_batch_allows_one_past_the_effective_size_limit(
        int $requested,
        int $maximum,
        int $expected,
    ): void {
        $bounds = $this->make(
            $this->request->sizeLimit($requested),
            limits: new SearchLimits(maxSearchSize: $maximum),
        )->bounds;

        self::assertSame(
            $expected,
            $bounds->firstBatchSize(1000),
        );
    }

    /**
     * @return array<string, array{int, int, int}>
     */
    public static function searchSizes(): array
    {
        return [
            'no size limit' => [
                0,
                0,
                1000,
            ],
            'client alone' => [
                500,
                0,
                501,
            ],
            'server alone' => [
                0,
                10,
                11,
            ],
            'client asks for fewer' => [
                5,
                10,
                6,
            ],
            'server allows fewer' => [
                10,
                5,
                6,
            ],
        ];
    }

    private function make(
        SearchRequest $request,
        SubentryVisibility $subentries = SubentryVisibility::All,
        ?SearchLimits $limits = null,
        ?PageSlice $slice = null,
    ): StorageListOptions {
        return $this->subject->make(
            $request,
            new Dn('dc=foo,dc=bar'),
            new ControlBag(),
            $subentries,
            new SearchReadOptions(
                limits: $limits,
                slice: $slice,
            ),
        );
    }

    private function typedownOn(string $attribute): ControlBag
    {
        return new ControlBag(
            new VlvControl(
                before: 0,
                after: 0,
                assertion: 'x',
            ),
            new SortingControl(SortKey::ascending($attribute)),
        );
    }
}
