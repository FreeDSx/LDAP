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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler;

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
use FreeDSx\Ldap\Protocol\LdapMessage;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerVlvHandler;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\UnrestrictedReadScope;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NoLinkedValues;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\StrippedEntryMatcher;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Clock\SystemClock;
use FreeDSx\Ldap\Server\Resources\SystemResources;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Vlv\VlvListWalker;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\SequenceClock;
use Tests\Support\FreeDSx\Ldap\Server\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServerVlvHandlerTest extends TestCase
{
    private ReadBackendInterface&MockObject $mockBackend;

    private Schema $schema;

    private RequestBudget $budget;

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
        $this->entries = array_map(
            static fn(string $cn): Entry => Entry::create(
                sprintf(
                    'cn=%s,dc=foo,dc=bar',
                    $cn,
                ),
                ['cn' => $cn],
            ),
            range(
                'a',
                'h',
            ),
        );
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

    public function testItGivesTheSecondReadOnlyTheTimeLeft(): void
    {
        /** @var ArrayObject<int, ?int> $timeLimits */
        $timeLimits = new ArrayObject();
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                ?SearchLimits $limits,
            ) use ($timeLimits): EntryStream {
                $timeLimits[] = $limits?->maxSearchTimeLimit();

                return $this->streamOf($this->entries);
            });
        $this->subject = $this->makeHandler(clock: new SequenceClock(
            '2026-01-01 00:00:00',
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
            [0, 3],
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

    private function makeHandler(
        int $shareLimit = 0,
        ClockInterface $clock = new SystemClock(),
        SearchLimits $limits = new SearchLimits(),
    ): ServerVlvHandler {
        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->method('readScope')
            ->willReturn(new UnrestrictedReadScope());
        $filterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $filterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        return new ServerVlvHandler(
            walker: new VlvListWalker(
                $this->mockBackend,
                new StrippedEntryMatcher(
                    $filterEvaluator,
                    $this->schema,
                    new LinkedAttributes($this->schema),
                    new LinkedLeafWitness(
                        new NoLinkedValues(),
                        new LinkedAttributes($this->schema),
                        $this->schema,
                    ),
                ),
                $accessControl,
                $this->schema,
                new HeldResponses(
                    $this->budget,
                    $shareLimit > 0 ? 100_000 : 0,
                    new IdentityShare(
                        new ServerAuthorization(TestServerOptions::defaults()),
                        $shareLimit,
                    ),
                ),
                $clock,
                $limits,
            ),
            schema: $this->schema,
        );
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
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            1,
            $this->search($timeLimit),
            $vlv,
            new SortingControl(SortKey::ascending('cn')),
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
