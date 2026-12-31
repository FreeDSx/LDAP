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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search;

use ArrayObject;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Factory\HandlerContext;
use FreeDSx\Ldap\Protocol\Factory\HandlerId;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerFactoryMap;
use FreeDSx\Ldap\Protocol\LdapMessage;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\Queue\ConnectionControl;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerVlvHandler;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadVerdict;
use FreeDSx\Ldap\Server\AccessControl\Read\UnrestrictedReadScope;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Paging\PagingSessions;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Vlv\ValueTargetValidator;
use FreeDSx\Ldap\Server\Vlv\VlvListWalker;
use FreeDSx\Ldap\Server\Vlv\VlvRefusedException;
use FreeDSx\Ldap\Server\Vlv\VlvStorageReader;
use FreeDSx\Ldap\Server\Vlv\VlvWindowReader;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Rule\InvocationOrder;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\SequenceClock;
use Tests\Support\FreeDSx\Ldap\Schema\RuleUnderTestSchema;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ServerVlvHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private ReadBackendInterface&MockObject $mockBackend;

    private Schema $schema;

    private RequestBudget $budget;

    private HeldRequests $heldRequests;

    private ServerVlvHandler $subject;

    /**
     * @var list<Entry>
     */
    private array $entries;

    protected function setUp(): void
    {
        $this->mockBackend = $this->createMock(ReadBackendInterface::class);
        $this->schema = SchemaResource::Core->load();
        $this->budget = new RequestBudget(
            new CallbackSleeper(),
            $this->createMock(SystemResources::class),
        );
        $this->entries = $this->entriesNamed(...range(
            'a',
            'h',
        ));
        $this->subject = $this->makeHandler();
    }

    /**
     * @param list<string> $expected
     */
    #[DataProvider('windows')]
    public function testItReturnsTheWindowAroundTheTarget(
        VlvControl $vlv,
        array $expected,
        int $target,
    ): void {
        $this->listing($this->entries);

        $responses = $this->responsesTo($this->vlvMessage($vlv));

        self::assertSame(
            $expected,
            $this->entryNames($responses),
        );
        self::assertEquals(
            new VlvResponseControl(
                offset: $target,
                count: 8,
                result: ResultCode::SUCCESS,
            ),
            $this->done($responses)->controls()->get(Control::OID_VLV_RESPONSE),
        );
        self::assertEquals(
            new SortingResponseControl(ResultCode::SUCCESS),
            $this->done($responses)->controls()->get(Control::OID_SORTING_RESPONSE),
        );
    }

    /**
     * @return iterable<string, array{VlvControl, list<string>, int}>
     */
    public static function windows(): iterable
    {
        yield 'a window crossing the start' => [
            new VlvControl(
                before: 2,
                after: 1,
                offset: 1,
                count: 0,
            ),
            ['a', 'b'],
            1,
        ];
        yield 'a window inside the list' => [
            new VlvControl(
                before: 1,
                after: 1,
                offset: 4,
                count: 0,
            ),
            ['c', 'd', 'e'],
            4,
        ];
        yield 'a window crossing the end' => [
            new VlvControl(
                before: 1,
                after: 2,
                offset: 8,
                count: 0,
            ),
            ['g', 'h'],
            8,
        ];
        yield 'a target scaled from the client count' => [
            new VlvControl(
                before: 0,
                after: 0,
                offset: 50,
                count: 100,
            ),
            ['d'],
            4,
        ];
        yield 'a typedown to a value an entry holds' => [
            new VlvControl(
                before: 1,
                after: 1,
                assertion: 'C',
            ),
            ['b', 'c', 'd'],
            3,
        ];
        yield 'a typedown between two values' => [
            new VlvControl(
                before: 1,
                after: 1,
                assertion: 'cc',
            ),
            ['c', 'd', 'e'],
            4,
        ];
        yield 'a typedown past every value' => [
            new VlvControl(
                before: 1,
                after: 1,
                assertion: 'z',
            ),
            ['h'],
            9,
        ];
    }

    /**
     * @param list<string> $listed
     * @param list<string> $withheld
     * @param list<string> $expected
     */
    #[DataProvider('typedownsOverSortKeys')]
    public function testATypedownTargetsTheFirstEntryReachingTheValueInTheKeyOrder(
        array $listed,
        SortingControl $sort,
        array $withheld,
        array $expected,
        int $target,
    ): void {
        $this->listing($this->entriesNamed(...$listed));
        $this->subject = $this->makeHandler(withheld: $withheld);

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 1,
                after: 1,
                assertion: 'cc',
            ),
            sort: $sort,
        ));

        self::assertSame(
            [$expected, $target, ResultCode::SUCCESS],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->sortResponse($responses)->getResult(),
            ],
        );
    }

    /**
     * @return iterable<string, array{list<string>, SortingControl, list<string>, list<string>, int}>
     */
    public static function typedownsOverSortKeys(): iterable
    {
        $ascending = range(
            'a',
            'h',
        );
        $descending = array_reverse($ascending);

        yield 'a descending key' => [
            $descending,
            new SortingControl(SortKey::descending('cn')),
            [],
            ['d', 'c', 'b'],
            6,
        ];
        yield 'an ascending key withheld from the identity' => [
            $ascending,
            new SortingControl(SortKey::ascending('cn')),
            ['cn'],
            ['a', 'b'],
            1,
        ];
        yield 'a descending key withheld from the identity' => [
            $descending,
            new SortingControl(SortKey::descending('cn')),
            ['cn'],
            ['a'],
            9,
        ];
        yield 'a readable key ahead of one withheld from the identity' => [
            $ascending,
            new SortingControl(
                SortKey::ascending('cn'),
                SortKey::ascending('sn'),
            ),
            ['sn'],
            ['c', 'd', 'e'],
            4,
        ];
    }

    public function testATypedownPreparesItsAssertionOnceForTheWholeList(): void
    {
        $rule = new CaseIgnoreComparator();
        $comparator = $this->createMock(MatchingRuleComparatorInterface::class);
        $comparator->expects(self::once())
            ->method('prepare')
            ->willReturnCallback($rule->prepare(...));
        $this->subject = $this->makeHandler(resolved: RuleUnderTestSchema::resolved($comparator));
        $this->listing(array_map(
            static fn(string $value): Entry => Entry::create(
                sprintf(
                    'cn=%s,dc=foo,dc=bar',
                    $value,
                ),
                [RuleUnderTestSchema::ATTRIBUTE => $value],
            ),
            [
                'a',
                'b',
                'c',
                'd',
            ],
        ));

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 0,
                assertion: 'c',
            ),
            sort: new SortingControl(new SortKey(RuleUnderTestSchema::ATTRIBUTE)),
        ));

        self::assertSame(
            3,
            $this->vlvResponse($responses)->getOffset(),
        );
    }

    public function testATypedownComparesTheValuesHeldUnderEveryOptionOfTheKey(): void
    {
        $this->listing([
            Entry::create(
                'cn=a,dc=foo,dc=bar',
                ['cn' => 'a'],
            ),
            Entry::create(
                'cn=zz,dc=foo,dc=bar',
                [
                    'cn' => 'zz',
                    'cn;lang-fr' => 'cd',
                ],
            ),
            Entry::create(
                'cn=n,dc=foo,dc=bar',
                ['cn' => 'n'],
            ),
        ]);

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 0,
            after: 0,
            assertion: 'm',
        )));

        self::assertSame(
            3,
            $this->vlvResponse($responses)->getOffset(),
        );
    }

    /**
     * @param list<string> $withheld
     */
    #[DataProvider('vlvControlsForStorage')]
    public function testStorageIsHandedTheVlvControlOnlyForATypedownComparingItsKey(
        VlvControl $vlv,
        array $withheld,
        bool $expected,
    ): void {
        $handedOn = null;
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
            ) use (&$handedOn): EntryStream {
                $handedOn = $controls->has(Control::OID_VLV);

                return $this->streamOf($this->entries);
            });
        $this->subject = $this->makeHandler(withheld: $withheld);

        $this->responsesTo($this->vlvMessage($vlv));

        self::assertSame(
            $expected,
            $handedOn,
        );
    }

    /**
     * @return iterable<string, array{VlvControl, list<string>, bool}>
     */
    public static function vlvControlsForStorage(): iterable
    {
        $typedown = new VlvControl(
            before: 0,
            after: 0,
            assertion: 'c',
        );

        yield 'an offset' => [
            self::offset(
                1,
                0,
            ),
            [],
            false,
        ];
        yield 'a typedown' => [
            $typedown,
            [],
            true,
        ];
        yield 'a typedown on a withheld key' => [
            $typedown,
            ['cn'],
            false,
        ];
    }

    public function testASortKeyWithheldFromTheIdentityNeverReachesStorage(): void
    {
        $readable = SortKey::ascending('cn');
        $sortedOn = null;
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
            ) use (&$sortedOn): EntryStream {
                $sortedOn = $controls->get(Control::OID_SORTING);

                return $this->streamOf($this->entries);
            });
        $this->subject = $this->makeHandler(withheld: ['sn']);

        $this->responsesTo($this->vlvMessage(
            self::offset(
                1,
                0,
            ),
            sort: new SortingControl(
                $readable,
                SortKey::ascending('sn'),
            ),
        ));

        self::assertInstanceOf(
            SortingControl::class,
            $sortedOn,
        );
        self::assertSame(
            [$readable],
            $sortedOn->getSortKeys(),
        );
    }

    public function testASortItCannotPerformIsRefusedAlsoWhenTheKeyIsWithheld(): void
    {
        $this->listing($this->entries);
        $this->subject = $this->makeHandler(withheld: ['cn']);

        $this->expectException(VlvRefusedException::class);
        $this->expectExceptionCode(ResultCode::VIRTUAL_LIST_VIEW_ERROR);

        $this->responsesTo($this->vlvMessage(
            self::offset(
                1,
                0,
            ),
            sort: new SortingControl(SortKey::ascending(
                'cn',
                'caseExactOrderingMatch',
            )),
        ));
    }

    public function testAWindowReadFromStorageKeepsNoSortedWindow(): void
    {
        $this->mockBackend
            ->method('countMatches')
            ->willReturn(count($this->entries));
        /** @var ArrayObject<int, bool> $keepsWindow */
        $keepsWindow = new ArrayObject();
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                SearchReadOptions $read = new SearchReadOptions(),
            ) use ($keepsWindow): EntryStream {
                $slice = $read->slice;
                $keepsWindow[] = $slice->keepsWindow ?? false;

                return $this->streamOf(array_slice(
                    $this->entries,
                    $slice->after->position ?? 0,
                    $slice?->limit,
                ));
            });

        $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            offset: 4,
            count: 0,
        )));

        self::assertSame(
            [false],
            $keepsWindow->getArrayCopy(),
        );
    }

    public function testOnlyTheWindowIsReadWhenStorageCountsAListTheIdentitySeesInFull(): void
    {
        $this->storing(
            $this->entries,
            self::once(),
        );

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            offset: 4,
            count: 0,
        )));

        self::assertSame(
            [['c', 'd', 'e'], 4, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testTheListIsWalkedWhenTheGateTurnsAwayAnEntryStorageReturned(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope->method('isCurrent')->willReturn(true);
        $scope->method('isEveryEntryVisible')->willReturn(true);
        $scope->method('verdict')->willReturn(ReadVerdict::Allow);
        $scope
            ->method('isEntryVisible')
            ->willReturnCallback(static fn(Entry $entry): bool => $entry->getDn()->toString() !== 'cn=d,dc=foo,dc=bar');
        $this->storing(
            $this->entries,
            self::exactly(3),
        );
        $this->subject = $this->makeHandler(scope: $scope);

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            offset: 4,
            count: 0,
        )));

        self::assertSame(
            [['c', 'e', 'f'], 4, 7],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testATypedownOnAConcealedKeyIsPlacedFromTheStorageCount(): void
    {
        $this->storing(
            $this->entries,
            self::once(),
        );
        $this->subject = $this->makeHandler(withheld: ['cn']);

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 1,
                assertion: 'c',
            ),
            sort: new SortingControl(
                SortKey::ascending('cn'),
                SortKey::ascending('sn'),
            ),
        ));

        self::assertSame(
            [['a', 'b'], 1, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testTheListIsWalkedWhenAReloadWhileReadingHidesAnEntryOutsideTheWindow(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope->method('isCurrent')->willReturn(true);
        $scope->method('isEveryEntryVisible')->willReturnOnConsecutiveCalls(
            true,
            false,
        );
        $scope->method('verdict')->willReturn(ReadVerdict::Allow);
        $scope
            ->method('isEntryVisible')
            ->willReturnCallback(static fn(Entry $entry): bool => $entry->getDn()->toString() !== 'cn=h,dc=foo,dc=bar');
        $this->storing(
            $this->entries,
            self::exactly(3),
            self::once(),
        );
        $this->subject = $this->makeHandler(scope: $scope);

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            offset: 2,
            count: 0,
        )));

        self::assertSame(
            [['a', 'b', 'c'], 2, 7],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testAListWhoseSortKeysAreAllWithheldIsWalkedWithoutCountingIt(): void
    {
        $this->storing(
            $this->entries,
            self::exactly(2),
            self::never(),
        );
        $this->subject = $this->makeHandler(withheld: ['cn']);

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            offset: 4,
            count: 0,
        )));

        self::assertSame(
            [['c', 'd', 'e'], 4, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testADescendingTypedownOnAConcealedKeyIsPlacedPastTheEndFromTheStorageCount(): void
    {
        $this->storing(
            $this->entries,
            self::once(),
            self::once(),
        );
        $this->subject = $this->makeHandler(withheld: ['cn']);

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 1,
                after: 0,
                assertion: 'c',
            ),
            sort: new SortingControl(
                SortKey::descending('cn'),
                SortKey::ascending('sn'),
            ),
        ));

        self::assertSame(
            [['h'], 9, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testATypedownOnAKeyTheIdentityReadsNowhereIsPlacedFromTheStorageCount(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope->method('isCurrent')->willReturn(true);
        $scope->method('isEveryEntryVisible')->willReturn(true);
        $scope->method('isEntryVisible')->willReturn(true);
        $scope
            ->method('verdict')
            ->willReturnCallback(static fn(string $name): ReadVerdict => $name === 'sn'
                ? ReadVerdict::Deny
                : ReadVerdict::Allow);
        $this->storing(
            $this->entries,
            self::once(),
            self::once(),
        );
        $this->subject = $this->makeHandler(scope: $scope);

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 1,
                assertion: 'c',
            ),
            sort: new SortingControl(SortKey::ascending('sn')),
        ));

        self::assertSame(
            [['a', 'b'], 1, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testATypedownOnAReadableKeyIsPlacedAfterTheEntriesStorageCountsAheadOfIt(): void
    {
        $this->storing(
            $this->entries,
            self::once(),
            self::once(),
            ['c' => 2],
        );

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            assertion: 'c',
        )));

        self::assertSame(
            [['b', 'c', 'd'], 3, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testTheListIsWalkedWhenStorageCannotCountAheadOfATypedown(): void
    {
        $this->storing(
            $this->entries,
            self::exactly(2),
            aheadCounts: self::once(),
        );

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            assertion: 'c',
        )));

        self::assertSame(
            [['b', 'c', 'd'], 3],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
            ],
        );
    }

    public function testATypedownIsWalkedWhenAReloadWhileReadingStopsTheIdentityReadingItsKey(): void
    {
        /** @var ArrayObject<string, int> $reads */
        $reads = new ArrayObject([
            'sn' => 0,
            'pendingReloads' => 0,
        ]);
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope
            ->method('isCurrent')
            ->willReturnCallback(static function () use ($reads): bool {
                if ($reads['pendingReloads'] === 0) {
                    return true;
                }
                $reads['pendingReloads'] -= 1;

                return false;
            });
        $scope->method('isEveryEntryVisible')->willReturn(true);
        $scope->method('isEntryVisible')->willReturn(true);
        $scope
            ->method('verdict')
            ->willReturnCallback(static function (string $name) use ($reads): ReadVerdict {
                if ($name !== 'sn') {
                    return ReadVerdict::Allow;
                }
                if (++$reads['sn'] > 1) {
                    return ReadVerdict::Deny;
                }
                $reads['pendingReloads'] = 1;

                return ReadVerdict::Allow;
            });
        $this->storing(
            $this->entries,
            self::exactly(3),
            self::once(),
            ['c' => 2],
        );
        $this->subject = $this->makeHandler(scope: $scope);

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 1,
                assertion: 'c',
            ),
            sort: new SortingControl(SortKey::ascending('sn')),
        ));

        self::assertSame(
            [['a', 'b'], 1, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testATypedownCountedAheadOfMoreThanTheListHoldsTargetsPastItsEnd(): void
    {
        $this->storing(
            $this->entries,
            self::once(),
            self::once(),
            ['z' => 12],
        );

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 0,
            assertion: 'z',
        )));

        self::assertSame(
            [['h'], 9, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testATypedownOnAKeyReadableOnSomeEntriesWalksTheListWithoutCountingIt(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope->method('isCurrent')->willReturn(true);
        $scope->method('isEveryEntryVisible')->willReturn(true);
        $scope->method('isEntryVisible')->willReturn(true);
        $scope
            ->method('verdict')
            ->willReturnCallback(static fn(string $name): ReadVerdict => $name === 'sn'
                ? ReadVerdict::PerEntry
                : ReadVerdict::Allow);
        $this->storing(
            $this->entries,
            self::exactly(2),
            self::never(),
        );
        $this->subject = $this->makeHandler(scope: $scope);

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 1,
                assertion: 'c',
            ),
            sort: new SortingControl(SortKey::ascending('sn')),
        ));

        self::assertSame(
            [['a', 'b'], 1, 8],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testATypedownOnAnEmptyListTargetsPositionOne(): void
    {
        $this->listing([]);

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            assertion: 'c',
        )));

        self::assertSame(
            [[], 1, 0],
            [
                $this->entryNames($responses),
                $this->vlvResponse($responses)->getOffset(),
                $this->vlvResponse($responses)->getCount(),
            ],
        );
    }

    public function testItReturnsTheFirstEntriesOfAWindowPastTheServerSizeLimit(): void
    {
        $this->listing($this->entries);
        $this->subject = $this->makeHandler(limits: new SearchLimits(maxSearchSize: 2));

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 0,
            after: 4,
            offset: 1,
            count: 0,
        )));

        $done = $this->done($responses)->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ['a', 'b'],
            $this->entryNames($responses),
        );
        self::assertSame(
            ResultCode::SIZE_LIMIT_EXCEEDED,
            $done->getResultCode(),
        );
        self::assertEquals(
            new VlvResponseControl(
                offset: 1,
                count: 8,
                result: ResultCode::SUCCESS,
            ),
            $this->done($responses)->controls()->get(Control::OID_VLV_RESPONSE),
        );
    }

    public function testItAnswersAnEmptyListAtPositionZeroWithoutReadingItAgain(): void
    {
        $this->mockBackend
            ->expects($this->once())
            ->method('search')
            ->willReturnCallback(fn(): EntryStream => $this->streamOf([]));
        $this->subject = $this->makeHandler(clock: new SequenceClock(
            '2026-01-01 00:00:00',
            '2026-01-01 00:00:01',
            '2026-01-01 00:00:06',
        ));

        $responses = $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 5,
                offset: 1,
                count: 0,
            ),
            timeLimit: 5,
        ));

        self::assertSame(
            [],
            $this->entryNames($responses),
        );
        self::assertEquals(
            new VlvResponseControl(
                offset: 0,
                count: 0,
                result: ResultCode::SUCCESS,
            ),
            $this->done($responses)->controls()->get(Control::OID_VLV_RESPONSE),
        );
    }

    public function testItRefusesAWindowLargerThanTheServerHoldsForOneIdentity(): void
    {
        $this->listing($this->entries);
        $this->subject = $this->makeHandler((int) (1.5 * HeldResponse::estimate($this->entries[0])));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 0,
            after: 1,
            offset: 1,
            count: 0,
        )));
    }

    public function testAWindowReadFromStorageThatItsOwnRequestLeavesNoRoomForIsPastTheAdminLimit(): void
    {
        $this->storing(
            [Entry::create(
                'cn=big,dc=foo,dc=bar',
                [
                    'cn' => 'big',
                    'description' => str_repeat(
                        'x',
                        8_000,
                    ),
                ],
            )],
            self::any(),
        );
        $this->subject = $this->makeHandler(20_000);
        $message = $this->vlvMessage(new VlvControl(
            before: 0,
            after: 0,
            offset: 1,
            count: 0,
        ));
        $this->heldRequests->hold(
            $message,
            10_000,
            10,
            0,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->responsesTo($message);
    }

    public function testWhatAWindowHoldsIsCountedUntilTheWindowIsWritten(): void
    {
        $this->listing($this->entries);
        $this->subject = $this->makeHandler(100_000);

        $stream = $this->subject->handleRequest(
            $this->vlvMessage(new VlvControl(
                before: 0,
                after: 2,
                offset: 1,
                count: 0,
            )),
            $this->createMock(TokenInterface::class),
        );
        $heldBeforeWriting = $this->budget->held();
        iterator_to_array(
            $stream->generator(),
            false,
        );
        unset($stream);

        self::assertSame(
            [3 * HeldResponse::estimate($this->entries[0]), 0],
            [$heldBeforeWriting, $this->budget->held()],
        );
    }

    public function testItAnswersTimeLimitExceededWhenCountingTakesTheWholeTime(): void
    {
        $this->listing($this->entries);
        $this->subject = $this->makeHandler(clock: new SequenceClock(
            '2026-01-01 00:00:00',
            '2026-01-01 00:00:01',
            '2026-01-01 00:00:06',
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 0,
                offset: 1,
                count: 0,
            ),
            timeLimit: 5,
        ));
    }

    public function testItAnswersTimeLimitExceededWhenTheStorageCountTakesTheWholeTime(): void
    {
        $this->storing(
            $this->entries,
            self::never(),
            self::once(),
        );
        $this->subject = $this->makeHandler(clock: new SequenceClock(
            '2026-01-01 00:00:00',
            '2026-01-01 00:00:06',
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 0,
                offset: 1,
                count: 0,
            ),
            timeLimit: 5,
        ));
    }

    public function testTheStorageCountGetsTheVlvLookthroughAndEachReadOfAWalkTheRegularOne(): void
    {
        /** @var ArrayObject<int, string> $lookthroughs */
        $lookthroughs = new ArrayObject();
        $this->mockBackend
            ->method('countMatches')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                SearchReadOptions $read = new SearchReadOptions(),
            ) use ($lookthroughs): int {
                $lookthroughs[] = 'count ' . $read->limits?->maxSearchLookthrough();

                return count($this->entries);
            });
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                SearchReadOptions $read = new SearchReadOptions(),
            ) use ($lookthroughs): EntryStream {
                $lookthroughs[] = 'walk ' . $read->limits?->maxSearchLookthrough();

                return $this->streamOf($this->entries);
            });
        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->method('readScope')
            ->willReturn(new UnrestrictedReadScope());
        $accessControl
            ->method('mayFilterOnAttribute')
            ->willReturn(true);
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(
            maxSearchLookthrough: 5000,
            maxSearchVlvLookthrough: 100000,
        ));
        $handler = $this->fromContainer(
            ProtocolHandlerFactoryMap::class,
            [
                ReadBackendInterface::class => $this->mockBackend,
                AccessControlInterface::class => $accessControl,
            ],
            $options,
        )->make(
            HandlerId::Vlv,
            $this->handlerContext(),
            new ServerRequestContext(new LdapMessageRequest(
                1,
                Operations::read('dc=foo,dc=bar'),
            )),
        );
        self::assertInstanceOf(
            ServerVlvHandler::class,
            $handler,
        );
        $this->subject = $handler;

        $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 1,
            after: 1,
            assertion: 'c',
        )));

        self::assertSame(
            [
                'count 100000',
                'walk 5000',
                'walk 5000',
            ],
            $lookthroughs->getArrayCopy(),
        );
    }

    public function testBothPassesOfAWalkReadWithoutASizeHint(): void
    {
        $this->mockBackend
            ->expects(self::exactly(2))
            ->method('search')
            ->with(
                self::anything(),
                self::anything(),
                self::anything(),
                self::callback(static fn(SearchReadOptions $read): bool => !$read->withSizeHint),
            )
            ->willReturnCallback(fn(): EntryStream => $this->streamOf($this->entries));
        $this->subject = $this->makeHandler(limits: new SearchLimits(maxSearchSize: 2));

        $responses = $this->responsesTo($this->vlvMessage(new VlvControl(
            before: 0,
            after: 2,
            offset: 5,
            count: 0,
        )));

        self::assertSame(
            ['e', 'f'],
            $this->entryNames($responses),
        );
    }

    public function testEachReadOfAWalkGetsOnlyTheTimeLeft(): void
    {
        /** @var ArrayObject<int, ?int> $timeLimits */
        $timeLimits = new ArrayObject();
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                SearchReadOptions $read,
            ) use ($timeLimits): EntryStream {
                $timeLimits[] = $read->limits?->maxSearchTimeLimit();

                return $this->streamOf($this->entries);
            });
        $this->subject = $this->makeHandler(clock: new SequenceClock(
            '2026-01-01 00:00:00',
            '2026-01-01 00:00:01',
            '2026-01-01 00:00:02.5',
        ));

        $this->responsesTo($this->vlvMessage(
            new VlvControl(
                before: 0,
                after: 0,
                offset: 1,
                count: 0,
            ),
            timeLimit: 5,
        ));

        self::assertSame(
            [4, 3],
            $timeLimits->getArrayCopy(),
        );
    }

    /**
     * @param list<Control> $controls
     */
    #[DataProvider('unservedRequests')]
    public function testItAnswersARequestItCannotServe(
        array $controls,
        int $resultCode,
        ?int $vlvResult,
        ?int $sortResult,
    ): void {
        $this->listing($this->entries);

        try {
            $this->subject->handleRequest(
                new LdapMessageRequest(
                    1,
                    $this->search(),
                    ...$controls,
                ),
                $this->createMock(TokenInterface::class),
            );
            self::fail('The VLV search should have been refused.');
        } catch (OperationException $e) {
            $vlvResponse = $e->controls()->get(Control::OID_VLV_RESPONSE);
            $sortResponse = $e->controls()->get(Control::OID_SORTING_RESPONSE);

            self::assertSame(
                [$resultCode, $vlvResult, $sortResult],
                [
                    $e->getCode(),
                    $vlvResponse instanceof VlvResponseControl ? $vlvResponse->getResult() : null,
                    $sortResponse instanceof SortingResponseControl ? $sortResponse->getResult() : null,
                ],
            );
        }
    }

    /**
     * @return iterable<string, array{list<Control>, int, ?int, ?int}>
     */
    public static function unservedRequests(): iterable
    {
        $sort = new SortingControl(SortKey::ascending('cn'));

        yield 'an offset of 0' => [
            [
                self::offset(
                    0,
                    0,
                ),
                $sort,
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::OFFSET_RANGE_ERROR,
            null,
        ];
        yield 'an offset past the content count' => [
            [
                self::offset(
                    5,
                    3,
                ),
                $sort,
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::OFFSET_RANGE_ERROR,
            null,
        ];
        yield 'a negative content count' => [
            [
                self::offset(
                    1,
                    -1,
                ),
                $sort,
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::OFFSET_RANGE_ERROR,
            null,
        ];
        yield 'a sort by a rule the attribute cannot order by' => [
            [
                self::offset(
                    1,
                    0,
                ),
                new SortingControl(SortKey::ascending(
                    'cn',
                    'caseExactOrderingMatch',
                )),
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::INAPPROPRIATE_MATCHING,
            ResultCode::INAPPROPRIATE_MATCHING,
        ];
        yield 'a sort on a derived attribute' => [
            [
                self::offset(
                    1,
                    0,
                ),
                new SortingControl(SortKey::ascending(
                    'entryDN',
                    'distinguishedNameMatch',
                )),
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::UNWILLING_TO_PERFORM,
            ResultCode::UNWILLING_TO_PERFORM,
        ];
        yield 'a typedown value the ordering rule cannot compare' => [
            [
                new VlvControl(
                    before: 0,
                    after: 0,
                    assertion: 'c',
                ),
                new SortingControl(SortKey::ascending(
                    'cn',
                    'integerOrderingMatch',
                )),
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::INAPPROPRIATE_MATCHING,
            null,
        ];
        yield 'a sort control without keys' => [
            [
                self::offset(
                    1,
                    0,
                ),
                new SortingControl(),
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::SORT_CONTROL_MISSING,
            null,
        ];
        yield 'a content count past maxInt' => [
            [
                self::offset(
                    1,
                    LdapMessage::MAX_INT + 1,
                ),
                $sort,
            ],
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            ResultCode::OFFSET_RANGE_ERROR,
            null,
        ];
        yield 'an after count past maxInt' => [
            [
                new VlvControl(
                    before: 0,
                    after: LdapMessage::MAX_INT + 1,
                    offset: 1,
                    count: 0,
                ),
                $sort,
            ],
            ResultCode::PROTOCOL_ERROR,
            null,
            null,
        ];
    }

    public function testAFailureToReadThePolicyInEffectIsRaisedBeforeAnythingIsSent(): void
    {
        $this->listing($this->entries);
        $this->mockBackend
            ->method('get')
            ->willThrowException(new StorageIoException('The connection to the database was lost.'));

        $this->expectException(StorageIoException::class);

        $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                $this->search()->select('pwdPolicySubentry'),
                self::offset(
                    offset: 1,
                    count: 0,
                ),
                new SortingControl(new SortKey('cn')),
            ),
            $this->createMock(TokenInterface::class),
        );
    }

    private static function offset(
        int $offset,
        int $count,
    ): VlvControl {
        return new VlvControl(
            before: 0,
            after: 0,
            offset: $offset,
            count: $count,
        );
    }

    /**
     * @param list<string> $withheld
     */
    private function makeHandler(
        int $shareLimit = 0,
        ClockInterface $clock = new SystemClock(),
        SearchLimits $limits = new SearchLimits(),
        array $withheld = [],
        ReadScopeInterface $scope = new UnrestrictedReadScope(),
        ?ResolvedSchema $resolved = null,
    ): ServerVlvHandler {
        $schemaOverride = $resolved === null
            ? []
            : [ResolvedSchema::class => $resolved];
        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->method('readScope')
            ->willReturn($scope);
        $accessControl
            ->method('mayFilterOnAttribute')
            ->willReturnCallback(static fn(
                TokenInterface $token,
                string $attribute,
            ): bool => !in_array(
                $attribute,
                $withheld,
                true,
            ));
        $filterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $filterEvaluator
            ->method('evaluate')
            ->willReturn(true);
        $limit = $shareLimit > 0 ? 100_000 : 0;
        $share = new IdentityShare(
            new ServerAuthorization(new AuthSettings()),
            $shareLimit,
        );
        $this->heldRequests = new HeldRequests(
            $this->budget,
            $limit,
            $share,
        );
        $heldResponses = new HeldResponses(
            $this->budget,
            $limit,
            $share,
            $this->heldRequests,
        );

        return new ServerVlvHandler(
            windows: new VlvWindowReader(
                $this->fromContainer(
                    SearchResultGateFactory::class,
                    [
                        AccessControlInterface::class => $accessControl,
                        FilterEvaluatorInterface::class => $filterEvaluator,
                    ],
                ),
                new VlvStorageReader(
                    $this->mockBackend,
                    $heldResponses,
                    $limits,
                ),
                new VlvListWalker(
                    $this->mockBackend,
                    $heldResponses,
                    $this->fromContainer(
                        SortKeyComparator::class,
                        $schemaOverride,
                    ),
                    $limits,
                ),
                $clock,
                $limits,
            ),
            schema: $resolved->schema ?? $this->schema,
            withheldSortKeys: $this->fromContainer(
                WithheldSortKeyFilter::class,
                [AccessControlInterface::class => $accessControl],
            ),
            valueTargets: $this->fromContainer(
                ValueTargetValidator::class,
                $schemaOverride,
            ),
            effectivePolicy: $this->fromContainer(
                EffectivePolicyAttribute::class,
                [
                    AccessControlInterface::class => $accessControl,
                    ReadBackendInterface::class => $this->mockBackend,
                ],
            ),
        );
    }

    private function handlerContext(): HandlerContext
    {
        $share = new IdentityShare(
            new ServerAuthorization(new AuthSettings()),
            0,
        );

        return new HandlerContext(
            connection: $this->createMock(ConnectionControl::class),
            eventLogger: new EventLogger(null),
            pagingSessions: new PagingSessions(),
            heldResponses: new HeldResponses(
                $this->budget,
                0,
                $share,
                new HeldRequests(
                    $this->budget,
                    0,
                    $share,
                ),
            ),
            writeHandler: $this->createMock(WriteHandlerInterface::class),
            accountChanges: new AccountChangeReporter(new EventLogger(null)),
            changeGuard: $this->fromConnectionScope(PasswordPolicyChangeGuard::class),
            replicationConfidentiality: $this->fromConnectionScope(ReplicationConfidentiality::class),
        );
    }

    /**
     * @return list<Entry>
     */
    private function entriesNamed(string ...$names): array
    {
        return array_values(array_map(
            static fn(string $cn): Entry => Entry::create(
                sprintf(
                    'cn=%s,dc=foo,dc=bar',
                    $cn,
                ),
                ['cn' => $cn],
            ),
            $names,
        ));
    }

    /**
     * A backend that counts the entries, and those ahead of the typedowns it knows, and reads a slice by sorted offset.
     *
     * @param list<Entry> $entries
     * @param array<string, int> $aheadOf
     */
    private function storing(
        array $entries,
        InvocationOrder $searches,
        ?InvocationOrder $counts = null,
        array $aheadOf = [],
        ?InvocationOrder $aheadCounts = null,
    ): void {
        $this->mockBackend
            ->expects($counts ?? self::any())
            ->method('countMatches')
            ->willReturn(count($entries));
        $this->mockBackend
            ->expects($aheadCounts ?? self::any())
            ->method('countAhead')
            ->willReturnCallback(static fn(
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                string $assertion,
            ): ?int => $aheadOf[$assertion] ?? null);
        $this->mockBackend
            ->expects($searches)
            ->method('search')
            ->willReturnCallback(fn(
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                SearchReadOptions $read = new SearchReadOptions(),
            ): EntryStream => $this->streamOf($read->slice === null
                ? $entries
                : array_slice(
                    $entries,
                    $read->slice->after->position ?? 0,
                    $read->slice->limit,
                )));
    }

    /**
     * @param list<Entry> $entries
     */
    private function listing(array $entries): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(fn(): EntryStream => $this->streamOf($entries));
    }

    /**
     * @param list<Entry> $entries
     */
    private function streamOf(array $entries): EntryStream
    {
        return EntryStream::of((static function () use ($entries): Generator {
            yield from $entries;

            return null;
        })());
    }

    private function search(int $timeLimit = 0): SearchRequest
    {
        return Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope()
            ->setTimeLimit($timeLimit);
    }

    private function vlvMessage(
        VlvControl $vlv,
        int $timeLimit = 0,
        SortingControl $sort = new SortingControl(new SortKey('cn')),
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            1,
            $this->search($timeLimit),
            $vlv,
            $sort,
        );
    }

    /**
     * @return list<LdapMessageResponse>
     */
    private function responsesTo(LdapMessageRequest $message): array
    {
        return iterator_to_array(
            $this->subject->handleRequest(
                $message,
                $this->createMock(TokenInterface::class),
            )->generator(),
            false,
        );
    }

    /**
     * @param list<LdapMessageResponse> $responses
     * @return list<string>
     */
    private function entryNames(array $responses): array
    {
        $names = [];

        foreach ($responses as $response) {
            $entry = $response->getResponse();

            if ($entry instanceof SearchResultEntry) {
                $names[] = (string) $entry->getEntry()->get('cn')?->firstValue();
            }
        }

        return $names;
    }

    /**
     * @param list<LdapMessageResponse> $responses
     */
    private function vlvResponse(array $responses): VlvResponseControl
    {
        $control = $this->done($responses)->controls()->get(Control::OID_VLV_RESPONSE);
        self::assertInstanceOf(
            VlvResponseControl::class,
            $control,
        );

        return $control;
    }

    /**
     * @param list<LdapMessageResponse> $responses
     */
    private function sortResponse(array $responses): SortingResponseControl
    {
        $control = $this->done($responses)->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $control,
        );

        return $control;
    }

    /**
     * @param list<LdapMessageResponse> $responses
     */
    private function done(array $responses): LdapMessageResponse
    {
        $done = end($responses);
        self::assertInstanceOf(
            LdapMessageResponse::class,
            $done,
        );
        self::assertInstanceOf(
            SearchResultDone::class,
            $done->getResponse(),
        );

        return $done;
    }
}
