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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern\Query;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The VLV control (draft-ietf-ldapext-ldapv3-vlv-09): the window it returns, and how it answers a list it cannot serve.
 */
trait VlvControlTestsTrait
{
    public function testEveryVlvOffsetNamesTheEntryAtThatPositionOfThePlainSortedSearch(): void
    {
        $this->authenticateUser();
        $sorted = $this->sortedDNs();

        foreach ($sorted as $index => $dn) {
            $response = $this->ldapClient()->sendAndReceive(
                self::vlvSearch(),
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: $index + 1,
                    count: 0,
                ),
                self::sortByCn(),
            );

            self::assertSame(
                [[$dn], $index + 1, count($sorted)],
                [
                    $this->entryDNs($this->entriesOf($response)),
                    $this->vlvResponseOf($response->controls())?->getOffset(),
                    $this->vlvResponseOf($response->controls())?->getCount(),
                ],
            );
        }
    }

    public function testTheClientHelperScrollsAVlvListByPercentage(): void
    {
        $this->authenticateUser();
        $sorted = $this->sortedDNs();
        $vlv = $this->ldapClient()->vlv(
            self::vlvSearch(),
            'cn',
            1,
        );

        $middle = $vlv->asPercentage()->startAt(50)->getEntries();
        $later = $vlv->moveForward(25)->getEntries();

        self::assertSame(
            [
                array_slice(
                    $sorted,
                    (int) round(count($sorted) * 0.5) - 1,
                    2,
                ),
                array_slice(
                    $sorted,
                    (int) round(count($sorted) * 0.75) - 1,
                    2,
                ),
            ],
            [
                $this->entryDNs($middle),
                $this->entryDNs($later),
            ],
        );
    }

    #[DataProvider('typedownOrders')]
    public function testAVlvTypedownTargetsTheFirstEntryReachingTheValueInTheSortOrder(SortingControl $sort): void
    {
        $this->authenticateUser();
        $alice = 'cn=alice,ou=people,dc=foo,dc=bar';
        $sorted = $this->entryDNs($this->ldapClient()->search(
            self::vlvSearch(),
            $sort,
        ));

        $response = $this->ldapClient()->sendAndReceive(
            self::vlvSearch()->setAttributes(SearchRequest::ATTRIBUTES_NONE),
            new VlvControl(
                before: 0,
                after: 0,
                assertion: 'ALICE',
            ),
            $sort,
        );

        self::assertSame(
            [
                [$alice],
                array_search(
                    $alice,
                    $sorted,
                    true,
                ) + 1,
                count($sorted),
            ],
            [
                $this->entryDNs($this->entriesOf($response)),
                $this->vlvResponseOf($response->controls())?->getOffset(),
                $this->vlvResponseOf($response->controls())?->getCount(),
            ],
        );
    }

    /**
     * @return iterable<string, array{SortingControl}>
     */
    public static function typedownOrders(): iterable
    {
        yield 'ascending' => [new SortingControl(SortKey::ascending('cn'))];
        yield 'descending' => [new SortingControl(SortKey::descending('cn'))];
    }

    public function testAVlvTypedownOnAnIntegerKeyComparesValuesAsNumbers(): void
    {
        $this->authenticateUser();
        $search = Operations::search(Filters::present('uidNumber'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope()
            ->setAttributes(SearchRequest::ATTRIBUTES_NONE);
        $sort = new SortingControl(SortKey::ascending('uidNumber'));
        $smith = 'cn=Smith\, John,dc=foo,dc=bar';

        $response = $this->ldapClient()->sendAndReceive(
            $search,
            new VlvControl(
                before: 0,
                after: 0,
                assertion: '100',
            ),
            $sort,
        );

        self::assertSame(
            [
                ['cn=alice,ou=people,dc=foo,dc=bar', $smith],
                [$smith],
                2,
            ],
            [
                $this->entryDNs($this->ldapClient()->search(
                    $search,
                    $sort,
                )),
                $this->entryDNs($this->entriesOf($response)),
                $this->vlvResponseOf($response->controls())?->getOffset(),
            ],
        );
    }

    #[DataProvider('listsHoldingTheKey')]
    public function testAVlvTypedownPastEveryValueTargetsPastTheEndOfTheList(SearchRequest $search): void
    {
        $this->authenticateUser();
        $sorted = $this->entryDNs($this->ldapClient()->search(
            $search,
            self::sortByCn(),
        ));

        $response = $this->ldapClient()->sendAndReceive(
            $search,
            new VlvControl(
                before: 1,
                after: 1,
                assertion: 'zzz',
            ),
            self::sortByCn(),
        );

        self::assertSame(
            [
                array_slice(
                    $sorted,
                    -1,
                ),
                count($sorted) + 1,
                count($sorted),
            ],
            [
                $this->entryDNs($this->entriesOf($response)),
                $this->vlvResponseOf($response->controls())?->getOffset(),
                $this->vlvResponseOf($response->controls())?->getCount(),
            ],
        );
    }

    /**
     * @return iterable<string, array{SearchRequest}>
     */
    public static function listsHoldingTheKey(): iterable
    {
        yield 'a subtree' => [
            Operations::search(Filters::present('cn'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope()
                ->setAttributes(SearchRequest::ATTRIBUTES_NONE),
        ];
        yield 'a base object' => [
            Operations::search(Filters::present('objectClass'))
                ->base('cn=alice,ou=people,dc=foo,dc=bar')
                ->useBaseScope()
                ->setAttributes(SearchRequest::ATTRIBUTES_NONE),
        ];
    }

    public function testTheClientHelperTypesDownAVlvList(): void
    {
        $this->authenticateUser();
        $alice = 'cn=alice,ou=people,dc=foo,dc=bar';
        $sorted = $this->sortedDNs();
        $position = (int) array_search(
            $alice,
            $sorted,
            true,
        ) + 1;
        $vlv = $this->ldapClient()->vlv(
            self::vlvSearch(),
            'cn',
            1,
        );

        $entries = $vlv->startAtValue('alice')->getEntries();

        self::assertSame(
            [
                array_slice(
                    $sorted,
                    $position - 1,
                    2,
                ),
                $position,
            ],
            [
                $this->entryDNs($entries),
                $vlv->listOffset(),
            ],
        );
    }

    /**
     * @param list<Control> $controls
     */
    #[DataProvider('refusedVlvSearches')]
    public function testARefusedVlvSearchAnswersWithAVlvError(
        array $controls,
        int $vlvResult,
        ?int $sortResult,
    ): void {
        $this->authenticateUser();

        try {
            $this->ldapClient()->sendAndReceive(
                self::vlvSearch(),
                ...$controls,
            );
            self::fail('The VLV search should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::VIRTUAL_LIST_VIEW_ERROR, $vlvResult, $sortResult],
                [
                    $e->getCode(),
                    $this->vlvResponseOf($e->controls())?->getResult(),
                    $this->sortResponseOf($e->controls())?->getResult(),
                ],
            );
        }
    }

    /**
     * @return iterable<string, array{list<Control>, int, ?int}>
     */
    public static function refusedVlvSearches(): iterable
    {
        yield 'an offset past the end of the list' => [
            [
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: 99,
                    count: 0,
                ),
                self::sortByCn(),
            ],
            ResultCode::OFFSET_RANGE_ERROR,
            null,
        ];
        yield 'no sort control' => [
            [
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: 1,
                    count: 0,
                ),
            ],
            ResultCode::SORT_CONTROL_MISSING,
            null,
        ];
        yield 'a sort control without keys' => [
            [
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: 1,
                    count: 0,
                ),
                new SortingControl(),
            ],
            ResultCode::SORT_CONTROL_MISSING,
            null,
        ];
        yield 'a typedown value the ordering rule cannot compare' => [
            [
                new VlvControl(
                    before: 0,
                    after: 0,
                    assertion: 'alice',
                ),
                new SortingControl(SortKey::ascending(
                    'cn',
                    'integerOrderingMatch',
                )),
            ],
            ResultCode::INAPPROPRIATE_MATCHING,
            null,
        ];
        yield 'a sort the server cannot perform' => [
            [
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: 1,
                    count: 0,
                ),
                new SortingControl(SortKey::ascending('objectClass')),
            ],
            ResultCode::UNWILLING_TO_PERFORM,
            ResultCode::UNWILLING_TO_PERFORM,
        ];
    }

    /**
     * @param list<Control> $controls
     */
    #[DataProvider('failedVlvSearches')]
    public function testAVlvSearchFailingForAnotherReasonCarriesNoVlvResponse(
        SearchRequest $search,
        array $controls,
        int $resultCode,
        ?int $sortResult,
    ): void {
        $this->authenticateUser();

        try {
            $this->ldapClient()->sendAndReceive(
                $search,
                ...$controls,
            );
            self::fail('The VLV search should have failed.');
        } catch (OperationException $e) {
            self::assertSame(
                [$resultCode, null, $sortResult],
                [
                    $e->getCode(),
                    $this->vlvResponseOf($e->controls()),
                    $this->sortResponseOf($e->controls())?->getResult(),
                ],
            );
        }
    }

    /**
     * @return iterable<string, array{SearchRequest, list<Control>, int, ?int}>
     */
    public static function failedVlvSearches(): iterable
    {
        $vlv = new VlvControl(
            before: 0,
            after: 0,
            offset: 1,
            count: 0,
        );

        yield 'a negative before count' => [
            self::vlvSearch(),
            [
                new VlvControl(
                    before: -1,
                    after: 0,
                    offset: 1,
                    count: 0,
                ),
                self::sortByCn(),
            ],
            ResultCode::PROTOCOL_ERROR,
            null,
        ];
        yield 'a critical paging control beside a critical VLV' => [
            self::vlvSearch(),
            [
                (clone $vlv)->setCriticality(true),
                self::sortByCn(),
                (new PagingControl(5))->setCriticality(true),
            ],
            ResultCode::PROTOCOL_ERROR,
            null,
        ];
        yield 'a critical sort the server cannot perform' => [
            self::vlvSearch(),
            [
                $vlv,
                (new SortingControl(SortKey::ascending('objectClass')))->setCriticality(true),
            ],
            ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
            ResultCode::UNWILLING_TO_PERFORM,
        ];
        yield 'a base that does not exist' => [
            Operations::search(Filters::present('objectClass'))
                ->base('ou=missing,dc=foo,dc=bar')
                ->useSubtreeScope(),
            [
                $vlv,
                self::sortByCn(),
            ],
            ResultCode::NO_SUCH_OBJECT,
            null,
        ];
    }

    public function testAVlvWindowPastTheSizeLimitIsCutAndStillServiced(): void
    {
        $this->authenticateUser();

        try {
            $this->ldapClient()->sendAndReceive(
                self::vlvSearch()->setSizeLimit(2),
                new VlvControl(
                    before: 0,
                    after: 4,
                    offset: 1,
                    count: 0,
                ),
                self::sortByCn(),
            );
            self::fail('The window past the size limit should have been cut.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::SIZE_LIMIT_EXCEEDED, 1, ResultCode::SUCCESS, ResultCode::SUCCESS],
                [
                    $e->getCode(),
                    $this->vlvResponseOf($e->controls())?->getOffset(),
                    $this->vlvResponseOf($e->controls())?->getResult(),
                    $this->sortResponseOf($e->controls())?->getResult(),
                ],
            );
        }
    }

    public function testAnEmptyVlvListAnswersPositionZero(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->sendAndReceive(
            Operations::search(Filters::equal(
                'cn',
                'no-such-entry',
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new VlvControl(
                before: 0,
                after: 5,
                offset: 1,
                count: 0,
            ),
            self::sortByCn(),
        );

        self::assertSame(
            [0, 0, ResultCode::SUCCESS],
            [
                $this->vlvResponseOf($response->controls())?->getOffset(),
                $this->vlvResponseOf($response->controls())?->getCount(),
                $this->vlvResponseOf($response->controls())?->getResult(),
            ],
        );
    }

    public function testANonCriticalPagingControlBesideAVlvSearchIsIgnored(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->sendAndReceive(
            self::vlvSearch(),
            new VlvControl(
                before: 0,
                after: 2,
                offset: 1,
                count: 0,
            ),
            self::sortByCn(),
            new PagingControl(1),
        );

        self::assertSame(
            [3, 1, null],
            [
                count($this->entriesOf($response)),
                $this->vlvResponseOf($response->controls())?->getOffset(),
                $response->controls()->get(Control::OID_PAGING),
            ],
        );
    }

    public function testAVlvContextIdIsIgnoredAndNoneIsReturned(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->sendAndReceive(
            self::vlvSearch(),
            new VlvControl(
                before: 0,
                after: 0,
                offset: 1,
                count: 0,
                contextId: 'unknown',
            ),
            self::sortByCn(),
        );

        self::assertSame(
            [1, null],
            [
                $this->vlvResponseOf($response->controls())?->getOffset(),
                $this->vlvResponseOf($response->controls())?->getContextId(),
            ],
        );
    }

    public function testTheLookthroughLimitFailsAVlvSearchWithoutAVlvResponse(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--seed-entries=10',
                '--max-search-lookthrough=3',
            ],
        );
        $this->authenticateUser();

        try {
            $this->ldapClient()->sendAndReceive(
                self::vlvSearch(),
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: 1,
                    count: 0,
                ),
                self::sortByCn(),
            );
            self::fail('The VLV search should have exceeded the lookthrough limit.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::ADMIN_LIMIT_EXCEEDED, null],
                [
                    $e->getCode(),
                    $this->vlvResponseOf($e->controls()),
                ],
            );
        }
    }

    public function testAVlvLookthroughLimitReplacesTheRegularOneForAListStorageCounts(): void
    {
        if (!static::countsVlvLists()) {
            self::markTestSkipped('This backend walks every VLV list.');
        }
        $this->serveUnderSeparateLookthroughs();

        $response = $this->ldapClient()->sendAndReceive(
            self::vlvSearch(),
            new VlvControl(
                before: 0,
                after: 0,
                offset: 1,
                count: 0,
            ),
            self::sortByCn(),
        );

        self::assertSame(
            [ResultCode::SUCCESS, 1],
            [
                $this->vlvResponseOf($response->controls())?->getResult(),
                $this->vlvResponseOf($response->controls())?->getOffset(),
            ],
        );
        self::assertGreaterThan(
            10,
            $this->vlvResponseOf($response->controls())?->getCount(),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->sortedDNs();
    }

    public function testAVlvSearchTheServerWalksStaysUnderTheRegularLookthrough(): void
    {
        $this->serveUnderSeparateLookthroughs();

        try {
            $this->ldapClient()->sendAndReceive(
                self::vlvSearch(),
                new VlvControl(
                    before: 0,
                    after: 0,
                    assertion: '1',
                ),
                self::sortByCn(),
            );
            self::fail('The walked VLV search should have exceeded the regular lookthrough limit.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::ADMIN_LIMIT_EXCEEDED, null],
                [
                    $e->getCode(),
                    $this->vlvResponseOf($e->controls()),
                ],
            );
        }
    }

    private function serveUnderSeparateLookthroughs(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--seed-entries=10',
                '--max-search-lookthrough=3',
                '--max-search-vlv-lookthrough=100',
            ],
        );
        $this->authenticateUser();
    }

    private static function vlvSearch(): SearchRequest
    {
        return Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
    }

    private static function sortByCn(): SortingControl
    {
        return new SortingControl(SortKey::ascending('cn'));
    }

    /**
     * @return list<string>
     */
    private function sortedDNs(): array
    {
        return $this->entryDNs($this->ldapClient()->search(
            self::vlvSearch(),
            self::sortByCn(),
        ));
    }

    private function entriesOf(LdapMessageResponse $response): Entries
    {
        $search = $response->getResponse();
        self::assertInstanceOf(
            SearchResponse::class,
            $search,
        );

        return $search->getEntries();
    }

    /**
     * @return list<string>
     */
    private function entryDNs(Entries $entries): array
    {
        return array_values(array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $entries->toArray(),
        ));
    }

    private function vlvResponseOf(ControlBag $controls): ?VlvResponseControl
    {
        $control = $controls->get(Control::OID_VLV_RESPONSE);

        return $control instanceof VlvResponseControl
            ? $control
            : null;
    }

    private function sortResponseOf(ControlBag $controls): ?SortingResponseControl
    {
        $control = $controls->get(Control::OID_SORTING_RESPONSE);

        return $control instanceof SortingResponseControl
            ? $control
            : null;
    }
}
