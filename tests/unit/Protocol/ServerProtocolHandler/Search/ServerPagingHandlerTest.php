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
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\BudgetShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerPagingHandler;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\MatchedDnFilter;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\UnrestrictedReadScope;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Paging\PageFiller;
use FreeDSx\Ldap\Server\Paging\PagingRequest;
use FreeDSx\Ldap\Server\Paging\PagingRequestFingerprint;
use FreeDSx\Ldap\Server\Paging\PagingSession;
use FreeDSx\Ldap\Server\Paging\PagingSessions;
use FreeDSx\Ldap\Server\Paging\PagingSessionTracker;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use WeakReference;

class ServerPagingHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private PagingSessions $pagingSessions;

    private ServerQueue&MockObject $mockQueue;

    private ReadBackendInterface&MockObject $mockBackend;

    private FilterEvaluatorInterface&MockObject $mockFilterEvaluator;

    private AccessControlInterface&MockObject $mockAccessControl;

    private ServerPagingHandler $subject;

    private TokenInterface&MockObject $mockToken;

    private Schema $schema;

    private RequestBudget $budget;

    private ServerAuthorization $authorization;

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sentMessages = [];

    protected function setUp(): void
    {
        $this->mockToken = $this->createMock(TokenInterface::class);
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockBackend = $this->createMock(ReadBackendInterface::class);
        $this->mockFilterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $this->mockAccessControl = $this->createMock(AccessControlInterface::class);
        $this->pagingSessions = new PagingSessions();
        $this->schema = SchemaResource::Core->load();
        $this->budget = new RequestBudget(
            new CallbackSleeper(),
            $this->createMock(SystemResources::class),
        );
        $this->authorization = new ServerAuthorization(new AuthSettings());
        $this->sentMessages = [];

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->mockAccessControl
            ->method('readScope')
            ->willReturn(new UnrestrictedReadScope());
        $this->mockAccessControl
            ->method('isEntryVisible')
            ->willReturn(true);
        $this->mockAccessControl
            ->method('mayFilterOnAttribute')
            ->willReturn(true);

        $this->mockQueue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $messages): ServerQueue {
                foreach ($messages as $message) {
                    if (!$message instanceof LdapMessageResponse) {
                        continue;
                    }

                    $this->sentMessages[] = $message;
                }

                return $this->mockQueue;
            });

        $this->subject = $this->makeHandler();
    }

    public function test_a_page_can_read_only_DNs_for_matches_when_no_attributes_are_requested(): void
    {
        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->with(
                self::anything(),
                self::anything(),
                self::anything(),
                self::callback(static fn(SearchReadOptions $read): bool => $read->attributes === SearchAttributes::DNsOnly),
            )
            ->willReturnCallback($this->sliceAware());

        $this->drive(
            $this->subject,
            $this->makeSearchMessage(
                searchRequest: $this->makeSearchRequest('(cn=*)')->select(SearchRequest::ATTRIBUTES_NONE),
            ),
        );
    }

    public function test_a_paged_dn_only_base_search_skips_checking_visibility_of_every_entry(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope->expects(self::never())->method('isEveryEntryVisible');
        $access = $this->createStub(AccessControlInterface::class);
        $access->method('readScope')->willReturn($scope);
        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturnCallback($this->sliceAware());

        $this->drive(
            $this->makeHandler($access),
            $this->makeSearchMessage(
                searchRequest: $this->makeSearchRequest('(cn=*)')
                    ->select(SearchRequest::ATTRIBUTES_NONE)
                    ->useBaseScope(),
            ),
        );
    }

    public function test_a_page_is_filled_past_entries_access_control_hides(): void
    {
        $hidden = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $visible = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                $hidden,
                $visible,
            ));

        $subject = $this->makeHandler($this->hiding($hidden));

        // A page of one, whose first candidate is hidden, so filling it means reading on rather than answering short.
        $this->drive(
            $subject,
            $this->makeSearchMessage(size: 1),
        );

        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($visible))],
            $this->entryMessages(),
        );
    }

    public function test_a_page_filled_part_way_through_a_read_resumes_from_the_last_entry_it_took(): void
    {
        $entries = [];
        for ($i = 1; $i <= 10; $i++) {
            $entries[] = Entry::create("cn=$i,dc=foo,dc=bar", ['cn' => (string) $i]);
        }

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));

        // Hiding the first two starves the opening read, so the next one is widened and overshoots the page.
        $subject = $this->makeHandler(
            $this->hiding(
                $entries[0],
                $entries[1],
            ),
            new SearchLimits(maxSearchPageSize: 10),
        );

        $this->drive($subject, $this->makeSearchMessage(size: 2));

        self::assertEquals(
            [
                new LdapMessageResponse(2, new SearchResultEntry($entries[2])),
                new LdapMessageResponse(2, new SearchResultEntry($entries[3])),
            ],
            $this->entryMessages(),
        );

        $cookie = $this->donePagingControl()->getCookie();
        $this->sentMessages = [];

        $this->drive(
            $subject,
            $this->makeSearchMessage(
                size: 2,
                cookie: $cookie,
            ),
        );

        self::assertEquals(
            [
                new LdapMessageResponse(2, new SearchResultEntry($entries[4])),
                new LdapMessageResponse(2, new SearchResultEntry($entries[5])),
            ],
            $this->entryMessages(),
        );
    }

    public function test_a_page_filled_before_the_lookthrough_runs_out_is_answered_rather_than_refused(): void
    {
        $entries = [];
        for ($i = 1; $i <= 12; $i++) {
            $entries[] = Entry::create("cn=$i,dc=foo,dc=bar", ['cn' => (string) $i]);
        }

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));

        // Only the tenth candidate is visible, so filling the page spends the whole lookthrough.
        $subject = $this->makeHandler(
            $this->showingOnly($entries[9]),
            new SearchLimits(
                maxSearchPageSize: 1000,
                maxSearchPagedLookthrough: 10,
            ),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(size: 1),
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $done->getResultCode(),
        );
        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entries[9]))],
            $this->entryMessages(),
        );
    }

    public function test_a_read_after_one_that_placed_nothing_is_widened_without_a_page_size_cap(): void
    {
        $entries = self::numberedEntries(12);
        $sliceAware = $this->sliceAware(...$entries);
        /** @var ArrayObject<int, PageSlice> $slices */
        $slices = new ArrayObject();
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (mixed ...$args) use ($sliceAware, $slices): EntryStream {
                $this->recordedSlice(
                    $args,
                    $slices,
                );

                return $sliceAware(...$args);
            });
        $subject = $this->makeHandler(
            $this->showingOnly($entries[9]),
            new SearchLimits(maxSearchPageSize: 0),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(size: 1),
        );

        self::assertSame(
            [1, 1_000],
            array_map(
                static fn(PageSlice $slice): int => $slice->limit,
                array_slice(
                    $slices->getArrayCopy(),
                    0,
                    2,
                ),
            ),
        );
    }

    public function test_a_page_still_short_of_its_limit_is_refused_when_the_lookthrough_runs_out(): void
    {
        $entries = [];
        for ($i = 1; $i <= 12; $i++) {
            $entries[] = Entry::create("cn=$i,dc=foo,dc=bar", ['cn' => (string) $i]);
        }

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));

        // The page wants two, but the only visible entry is the tenth candidate.
        $subject = $this->makeHandler(
            $this->showingOnly($entries[9]),
            new SearchLimits(
                maxSearchPageSize: 1000,
                maxSearchPagedLookthrough: 10,
            ),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(size: 2),
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $done->getResultCode(),
        );
        self::assertSame(
            [],
            $this->entryMessages(),
        );
    }

    public function test_a_size_limit_probe_that_runs_out_of_lookthrough_is_refused(): void
    {
        $entries = [];
        for ($i = 1; $i <= 6; $i++) {
            $entries[] = Entry::create("cn=$i,dc=foo,dc=bar", ['cn' => (string) $i]);
        }

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));

        // The first two fill the page, so only the probe for a further match meets the hidden rest.
        $subject = $this->makeHandler(
            $this->showingOnly(
                $entries[0],
                $entries[1],
            ),
            new SearchLimits(maxSearchPagedLookthrough: 3),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(
                size: 2,
                searchRequest: $this->makeSearchRequest()->sizeLimit(2),
            ),
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $done->getResultCode(),
        );
    }

    public function test_it_should_call_the_backend_search_on_paging_start_and_return_entries(): void
    {
        $message = $this->makeSearchMessage(size: 10);

        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->with(self::isInstanceOf(SearchRequest::class))
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $result = $this->drive(
            $this->subject,
            $message,
        );

        self::assertEquals(
            [
                new LdapMessageResponse(2, new SearchResultEntry($entry1)),
                new LdapMessageResponse(2, new SearchResultEntry($entry2)),
            ],
            $this->entryMessages(),
        );
        // Generator was exhausted with only 2 entries, so paging is complete (cookie='').
        self::assertSame('', $this->donePagingControl()->getCookie());
        self::assertInstanceOf(SearchOperationResult::class, $result);
        self::assertSame(
            OperationOutcome::Succeeded,
            $result->outcome(),
        );
    }

    public function test_it_should_store_the_generator_and_return_a_cookie_when_more_entries_remain(): void
    {
        // Request only 1 entry, but backend yields 2, so generator is NOT exhausted.
        $message = $this->makeSearchMessage(size: 1);

        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $this->drive(
            $this->subject,
            $message,
        );

        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entry1))],
            $this->entryMessages(),
        );
        // Non-empty cookie means more entries remain.
        self::assertNotSame('', $this->donePagingControl()->getCookie());
    }

    public function test_it_should_continue_from_the_stored_cursor_on_subsequent_pages(): void
    {
        // First page: size=1 with 2 entries in the backend.
        $firstMessage = $this->makeSearchMessage(size: 1);

        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        // One search per page, since a page resumes from a position rather than from a result left open.
        $this->mockBackend
            ->expects(self::exactly(2))
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $this->drive($this->subject, $firstMessage);

        $capturedCookie = $this->donePagingControl()->getCookie();
        self::assertNotSame('', $capturedCookie);

        // Second page: use the captured cookie.
        $secondMessage = $this->makeSearchMessage(
            size: 10,
            cookie: $capturedCookie,
        );

        $this->drive($this->subject, $secondMessage);
    }

    public function test_a_session_resumes_from_the_next_request_without_keeping_the_first(): void
    {
        $subject = $this->makeHandler(
            $this->hiding(),
            backend: $this->backendFor(EntryFixture::inMemoryStorage(
                Entry::create('dc=foo,dc=bar', ['dc' => 'foo']),
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
                Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']),
            )),
        );
        $first = $this->makeSearchRequest('(cn=*)');
        $firstRequest = WeakReference::create($first);
        $firstFilter = WeakReference::create($first->getFilter());

        $this->drive(
            $subject,
            $this->makeSearchMessage(
                size: 1,
                searchRequest: $first,
            ),
        );
        unset($first);
        $cookie = $this->donePagingControl()->getCookie();

        self::assertNull($firstRequest->get());
        self::assertNull($firstFilter->get());

        $this->sentMessages = [];
        $this->drive(
            $subject,
            $this->makeSearchMessage(
                size: 1,
                cookie: $cookie,
                searchRequest: $this->makeSearchRequest('(cn=*)'),
            ),
        );

        self::assertSame(
            ['cn=2,dc=foo,dc=bar'],
            $this->entryDNs(),
        );
    }

    public function test_it_should_send_the_correct_response_if_paging_is_abandoned(): void
    {
        $session = $this->makeExistingSession();
        $message = $this->makeSearchMessage(
            size: 0,
            cookie: $session->nextCookie(),
        );

        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        $this->drive(
            $this->subject,
            $message,
        );

        self::assertSame([], $this->entryMessages());
        self::assertSame('', $this->donePagingControl()->getCookie());
    }

    public function test_it_sends_a_result_code_error_in_SearchResultDone_if_the_old_and_new_paging_requests_are_different(): void
    {
        $session = $this->makeExistingSession();
        $message = $this->makeSearchMessage(
            size: 10,
            cookie: $session->nextCookie(),
            searchRequest: $this->makeSearchRequest('(oh=no)'),
        );

        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        $this->drive(
            $this->subject,
            $message,
        );

        self::assertEquals(
            [
                new LdapMessageResponse(
                    $message->getMessageId(),
                    new SearchResultDone(
                        ResultCode::OPERATIONS_ERROR,
                        '',
                        "The search request and controls must be identical between paging requests.",
                    ),
                    new PagingControl(0, ''),
                ),
            ],
            $this->sentMessages,
        );
    }

    public function test_a_page_that_drops_the_sort_of_the_first_is_an_operations_error(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
                Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']),
            ));

        $this->drive(
            $this->subject,
            new LdapMessageRequest(
                2,
                $this->makeSearchRequest(),
                new PagingControl(
                    1,
                    '',
                ),
                new SortingControl(SortKey::ascending('cn')),
            ),
        );
        $cookie = $this->donePagingControl()->getCookie();
        $this->sentMessages = [];

        $this->drive(
            $this->subject,
            $this->makeSearchMessage(
                size: 1,
                cookie: $cookie,
            ),
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::OPERATIONS_ERROR,
            $done->getResultCode(),
        );
    }

    public function test_a_sort_key_withheld_from_the_identity_never_reaches_storage(): void
    {
        $readable = SortKey::ascending('cn');
        $sortedOn = null;
        $stream = $this->sliceAware();
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                mixed ...$rest,
            ) use (
                &$sortedOn,
                $stream,
            ): EntryStream {
                $sortedOn = $controls->get(Control::OID_SORTING);

                return $stream(
                    $request,
                    $subentries,
                    $controls,
                    ...$rest,
                );
            });

        $this->drive(
            $this->makeHandler(new RuleBasedAccessControl(AclRules::fromEmpty(
                operations: [OperationRule::allow(Subject::anyone())],
                filters: [FilterAccessRule::deny(
                    Subject::anyone(),
                    'sn',
                )],
            ))),
            new LdapMessageRequest(
                2,
                $this->makeSearchRequest(),
                new PagingControl(
                    1,
                    '',
                ),
                new SortingControl(
                    SortKey::ascending('sn'),
                    $readable,
                ),
            ),
        );

        self::assertInstanceOf(
            SortingControl::class,
            $sortedOn,
        );
        self::assertSame(
            [$readable],
            $sortedOn->getSortKeys(),
        );
    }

    public function test_it_throws_an_exception_if_the_paging_cookie_does_not_exist(): void
    {
        $message = $this->makeSearchMessage(
            size: 10,
            cookie: 'nonexistent-cookie',
            searchRequest: $this->makeSearchRequest('(oh=no)'),
        );

        self::expectExceptionObject(new OperationException(
            'The supplied cookie is invalid.',
            ResultCode::UNWILLING_TO_PERFORM,
        ));

        $this->subject->handleRequest(
            $message,
            $this->mockToken,
        );
    }

    public function test_it_rejects_a_negative_page_size_on_the_initial_request(): void
    {
        $message = $this->makeSearchMessage(size: -1);

        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        self::expectExceptionObject(new OperationException(
            'The paged results size must not be negative.',
            ResultCode::PROTOCOL_ERROR,
        ));

        $this->subject->handleRequest(
            $message,
            $this->mockToken,
        );
    }

    public function test_it_rejects_a_negative_page_size_on_a_subsequent_request(): void
    {
        $entry1 = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $entry2 = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);
        $entry3 = Entry::create('cn=3,dc=foo,dc=bar', ['cn' => '3']);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2, $entry3));

        $subject = $this->makeHandler(limits: new SearchLimits(maxSearchPageSize: 1));
        $this->drive($subject, $this->makeSearchMessage(size: 1));

        $cookie = $this->donePagingControl()->getCookie();
        self::assertNotSame('', $cookie);

        $this->sentMessages = [];

        try {
            $subject->handleRequest(
                $this->makeSearchMessage(
                    size: -1,
                    cookie: $cookie,
                ),
                $this->mockToken,
            );
            self::fail('Expected the negative page size to be rejected.');
        } catch (OperationException $e) {
            self::assertSame(
                'The paged results size must not be negative.',
                $e->getMessage(),
            );
            self::assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }

        // A negative size must not bypass the page bound and drain the rest of the result set.
        self::assertSame([], $this->entryMessages());
    }

    public function test_every_slice_of_one_page_carries_the_same_deadline(): void
    {
        $searchRequest = (new SearchRequest(Filters::raw('(foo=bar)')))
            ->base('dc=foo,dc=bar')
            ->timeLimit(30);

        $entries = [];
        foreach (range(1, 6) as $i) {
            $entries[] = Entry::create("cn={$i},dc=foo,dc=bar", ['cn' => (string) $i]);
        }

        $deadlines = [];
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (mixed ...$args) use ($entries, &$deadlines): EntryStream {
                $slice = self::readOptionsIn($args)?->slice;

                if ($slice !== null) {
                    $deadlines[] = $slice->deadline;
                }

                return ($this->sliceAware(...$entries))(...$args);
            });

        // Access control hides every entry, so the page is filled from slice after slice until the result runs out.
        $subject = $this->makeHandler(
            $this->showingOnly(),
            new SearchLimits(maxSearchPageSize: 2),
        );
        $this->drive($subject, $this->makeSearchMessage(size: 2, searchRequest: $searchRequest));

        self::assertGreaterThan(
            1,
            count($deadlines),
        );
        self::assertNotNull($deadlines[0]);
        self::assertCount(
            1,
            array_unique($deadlines),
        );
    }

    public function test_it_should_return_size_limit_exceeded_on_first_page_when_limit_is_hit(): void
    {
        $searchRequest = (new SearchRequest(Filters::raw('(foo=bar)')))
            ->base('dc=foo,dc=bar')
            ->sizeLimit(1);
        $message = $this->makeSearchMessage(size: 10, searchRequest: $searchRequest);

        $entry1 = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $entry2 = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);

        // The page fills to the limit, then one more read looks for the further match that proves overflow.
        $this->mockBackend
            ->expects(self::exactly(2))
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $this->drive($this->subject, $message);

        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entry1))],
            $this->entryMessages(),
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $done);
        self::assertSame(ResultCode::SIZE_LIMIT_EXCEEDED, $done->getResultCode());
        self::assertSame('', $this->donePagingControl()->getCookie());
    }

    public function test_size_limit_applies_per_page_not_cumulatively(): void
    {
        $searchRequest = (new SearchRequest(Filters::raw('(foo=bar)')))
            ->base('dc=foo,dc=bar')
            ->sizeLimit(2);

        $entry1 = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $entry2 = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);
        $entry3 = Entry::create('cn=3,dc=foo,dc=bar', ['cn' => '3']);
        $entry4 = Entry::create('cn=4,dc=foo,dc=bar', ['cn' => '4']);

        $this->mockBackend
            ->expects(self::exactly(3))
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2, $entry3, $entry4));

        // First page: pageSize=1, sizeLimit=2 — gets entry1, stores the cursor
        $this->drive(
            $this->subject,
            $this->makeSearchMessage(size: 1, searchRequest: $searchRequest),
        );

        $capturedCookie = $this->donePagingControl()->getCookie();
        self::assertNotSame('', $capturedCookie, 'Expected a non-empty cookie after the first page.');

        // Second page: pageSize=10, sizeLimit=2 — gets entry2+entry3 (hits limit), entry4 unread → SIZE_LIMIT_EXCEEDED
        $this->drive(
            $this->subject,
            $this->makeSearchMessage(
                size: 10,
                cookie: $capturedCookie,
                searchRequest: $searchRequest,
            ),
        );

        $sizeLimitExceededSeen = false;
        foreach ($this->sentMessages as $message) {
            $done = $message->getResponse();
            if ($done instanceof SearchResultDone && $done->getResultCode() === ResultCode::SIZE_LIMIT_EXCEEDED) {
                $sizeLimitExceededSeen = true;

                break;
            }
        }

        self::assertTrue($sizeLimitExceededSeen, 'Expected SIZE_LIMIT_EXCEEDED on the second page.');
    }

    public function test_server_max_search_size_applies_to_paged_search_when_client_requests_no_limit(): void
    {
        $searchRequest = (new SearchRequest(Filters::raw('(foo=bar)')))
            ->base('dc=foo,dc=bar')
            ->sizeLimit(0);
        $message = $this->makeSearchMessage(size: 10, searchRequest: $searchRequest);

        $entry1 = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $entry2 = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $subject = $this->makeHandler(limits: new SearchLimits(maxSearchSize: 1));
        $this->drive($subject, $message);

        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entry1))],
            $this->entryMessages(),
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $done);
        self::assertSame(ResultCode::SIZE_LIMIT_EXCEEDED, $done->getResultCode());
    }

    public function test_starting_a_session_at_the_limit_evicts_the_least_recent(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
                Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']),
            ));

        $subject = $this->makeHandler(limits: new SearchLimits(maxPagingSessions: 2));

        // Each leaves a page outstanding, so none of them completes and releases its slot.
        $this->drive($subject, $this->makeSearchMessage(size: 1));
        $firstCookie = $this->donePagingControl()->getCookie();
        $this->drive($subject, $this->makeSearchMessage(size: 1));
        $this->drive($subject, $this->makeSearchMessage(size: 1));

        self::assertSame(
            2,
            $this->pagingSessions->count(),
        );
        self::assertFalse(
            $this->pagingSessions->has($firstCookie),
            'Resuming an evicted session must be refused.',
        );
    }

    public function test_a_search_finished_in_one_page_evicts_no_session_at_the_limit(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
                Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']),
            ));

        $subject = $this->makeHandler(limits: new SearchLimits(maxPagingSessions: 1));

        $this->drive($subject, $this->makeSearchMessage(size: 1));
        $unfinishedCookie = $this->donePagingControl()->getCookie();
        $this->sentMessages = [];
        $this->drive($subject, $this->makeSearchMessage(size: 10));

        self::assertTrue($this->pagingSessions->has($unfinishedCookie));
    }

    public function test_a_session_that_runs_to_completion_releases_its_slot(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
            ));

        $subject = $this->makeHandler(limits: new SearchLimits(maxPagingSessions: 2));

        // A page larger than the result set finishes the search outright.
        $this->drive($subject, $this->makeSearchMessage(size: 10));
        $this->drive($subject, $this->makeSearchMessage(size: 10));
        $this->drive($subject, $this->makeSearchMessage(size: 10));

        self::assertSame(
            0,
            $this->pagingSessions->count(),
            'Completed sessions must be reclaimed without waiting for eviction.',
        );
    }

    public function test_an_abandoned_session_releases_its_slot(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
                Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']),
            ));

        $subject = $this->makeHandler(limits: new SearchLimits(maxPagingSessions: 2));

        $this->drive($subject, $this->makeSearchMessage(size: 1));
        $cookie = $this->donePagingControl()->getCookie();

        // RFC 2696 section 3: a zero page size with the cookie abandons the search.
        $this->drive($subject, $this->makeSearchMessage(size: 0, cookie: $cookie));

        self::assertSame(
            0,
            $this->pagingSessions->count(),
        );
    }

    public function test_sessions_are_not_evicted_when_no_limit_is_set(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']),
                Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']),
            ));

        $subject = $this->makeHandler(limits: new SearchLimits(maxPagingSessions: 0));

        $this->drive($subject, $this->makeSearchMessage(size: 1));
        $this->drive($subject, $this->makeSearchMessage(size: 1));
        $this->drive($subject, $this->makeSearchMessage(size: 1));

        self::assertSame(
            3,
            $this->pagingSessions->count(),
        );
    }

    public function test_server_max_page_size_caps_client_page_size(): void
    {
        $message = $this->makeSearchMessage(size: 10);

        $entry1 = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $entry2 = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $subject = $this->makeHandler(limits: new SearchLimits(maxSearchPageSize: 1));
        $this->drive($subject, $message);

        // Only 1 entry returned despite client requesting page size 10.
        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entry1))],
            $this->entryMessages(),
        );
        // Non-empty cookie means entry2 is still waiting.
        self::assertNotSame('', $this->donePagingControl()->getCookie());
    }

    public function test_a_search_started_with_a_size_of_zero_returns_no_entries_and_an_empty_cookie(): void
    {
        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        $this->drive(
            $this->subject,
            $this->makeSearchMessage(size: 0),
        );

        $response = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
        self::assertSame(
            [],
            $this->entryMessages(),
        );
        self::assertSame(
            '',
            $this->donePagingControl()->getCookie(),
        );
    }

    public function test_client_page_size_is_honoured_when_below_server_max(): void
    {
        $message = $this->makeSearchMessage(size: 1);

        $entry1 = Entry::create('cn=1,dc=foo,dc=bar', ['cn' => '1']);
        $entry2 = Entry::create('cn=2,dc=foo,dc=bar', ['cn' => '2']);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry1, $entry2));

        $subject = $this->makeHandler(limits: new SearchLimits(maxSearchPageSize: 5));
        $this->drive($subject, $message);

        // Client requested 1 per page; server max is 5 — client's lower value wins.
        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entry1))],
            $this->entryMessages(),
        );
        self::assertNotSame('', $this->donePagingControl()->getCookie());
    }

    public function test_it_should_suppress_an_entry_the_identity_may_not_see(): void
    {
        $entry1 = Entry::create(
            'cn=1,dc=foo,dc=bar',
            ['cn' => '1'],
        );
        $entry2 = Entry::create(
            'cn=2,dc=foo,dc=bar',
            ['cn' => '2'],
        );
        $message = $this->makeSearchMessage(size: 10);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                $entry1,
                $entry2,
            ));

        $subject = $this->makeHandler($this->hiding($entry1));
        $this->drive($subject, $message);

        self::assertEquals(
            [new LdapMessageResponse(2, new SearchResultEntry($entry2))],
            $this->entryMessages(),
        );
    }

    public function test_it_should_skip_entry_when_filter_no_longer_matches_after_acl_stripping(): void
    {
        $entry = Entry::create(
            'cn=1,dc=foo,dc=bar',
            ['cn' => '1', 'secret' => 'val'],
        );
        $message = $this->makeSearchMessage(
            size: 10,
            searchRequest: $this->makeSearchRequest('(secret=val)'),
        );

        $mockFilterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $mockFilterEvaluator
            ->method('evaluate')
            ->willReturnCallback(static fn(Entry $e): bool => $e === $entry);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware($entry));

        $subject = $this->makeHandler(
            new RuleBasedAccessControl(AclRules::fromEmpty(
                operations: [OperationRule::allow(Subject::anyone())],
                attributes: [AttributeRule::deny(
                    Subject::anyone(),
                    Target::any(),
                    'secret',
                )->forRead()],
            )),
            filterEvaluator: $mockFilterEvaluator,
        );
        $this->drive($subject, $message);

        self::assertSame([], $this->entryMessages());
    }

    public function test_sort_control_appends_sorting_response_control_to_done_message(): void
    {
        $message = new LdapMessageRequest(
            2,
            $this->makeSearchRequest(),
            new PagingControl(10, ''),
            new SortingControl(SortKey::ascending('cn')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware());

        $this->drive(
            $this->subject,
            $message,
        );

        $sortControl = $this->doneMessage()->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortControl,
        );
        self::assertSame(
            0,
            $sortControl->getResult(),
        );
    }

    public function test_sort_by_unknown_attribute_reports_no_such_attribute(): void
    {
        $message = new LdapMessageRequest(
            2,
            $this->makeSearchRequest(),
            new PagingControl(10, ''),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware());

        $this->drive(
            $this->subject,
            $message,
        );

        $sortControl = $this->doneMessage()->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortControl,
        );
        self::assertSame(
            ResultCode::NO_SUCH_ATTRIBUTE,
            $sortControl->getResult(),
        );
        self::assertSame(
            'bogusAttr',
            $sortControl->getAttribute(),
        );
    }

    public function test_an_unsortable_critical_sort_fails_the_paged_search_and_returns_no_entries(): void
    {
        $message = new LdapMessageRequest(
            2,
            $this->makeSearchRequest(),
            new PagingControl(10, ''),
            (new SortingControl(SortKey::ascending('bogusAttr')))->setCriticality(true),
        );

        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        $this->drive(
            $this->subject,
            $message,
        );

        self::assertCount(
            1,
            $this->sentMessages,
            'No entries may be returned when a critical sort cannot be honored.',
        );

        $done = $this->doneMessage();
        $response = $done->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
            $response->getResultCode(),
        );
        self::assertInstanceOf(
            SortingResponseControl::class,
            $done->controls()->get(Control::OID_SORTING_RESPONSE),
        );
    }

    public function test_an_unsortable_critical_sort_discards_the_paged_result_set(): void
    {
        $message = new LdapMessageRequest(
            2,
            $this->makeSearchRequest(),
            new PagingControl(10, ''),
            (new SortingControl(SortKey::ascending('bogusAttr')))->setCriticality(true),
        );

        $this->drive(
            $this->subject,
            $message,
        );

        $paging = $this->doneMessage()->controls()->get(Control::OID_PAGING);
        self::assertInstanceOf(
            PagingControl::class,
            $paging,
        );
        self::assertSame(
            '',
            $paging->getCookie(),
        );
        self::assertSame(
            0,
            $this->pagingSessions->count(),
        );
    }

    public function test_an_unsortable_non_critical_paged_sort_still_returns_entries(): void
    {
        $message = new LdapMessageRequest(
            2,
            $this->makeSearchRequest(),
            new PagingControl(10, ''),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(
                Entry::create('dc=foo,dc=bar', ['cn' => 'foo']),
            ));

        $this->drive(
            $this->subject,
            $message,
        );

        $response = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
        self::assertGreaterThan(
            1,
            count($this->sentMessages),
        );
    }

    public function test_an_unsortable_non_critical_paged_sort_is_not_passed_to_the_backend(): void
    {
        $message = new LdapMessageRequest(
            2,
            $this->makeSearchRequest(),
            new PagingControl(
                10,
                '',
            ),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        $this->mockBackend
            ->expects(self::atLeastOnce())
            ->method('search')
            ->with(
                self::anything(),
                self::anything(),
                self::callback(static fn(ControlBag $controls): bool => !$controls->has(Control::OID_SORTING)),
            )
            ->willReturnCallback($this->sliceAware(
                Entry::create(
                    'dc=foo,dc=bar',
                    ['cn' => 'foo'],
                ),
            ));

        $this->drive(
            $this->subject,
            $message,
        );

        $response = $this->doneMessage()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
    }

    public function test_a_sorted_page_that_fails_omits_the_sorting_response_control(): void
    {
        $this->mockBackend
            ->method('search')
            ->willThrowException(new OperationException(
                'Administrative limit exceeded.',
                ResultCode::ADMIN_LIMIT_EXCEEDED,
            ));

        $this->drive(
            $this->subject,
            new LdapMessageRequest(
                2,
                $this->makeSearchRequest(),
                new PagingControl(
                    10,
                    '',
                ),
                (new SortingControl(SortKey::ascending('cn')))->setCriticality(true),
            ),
        );

        $done = $this->doneMessage();
        $response = $done->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $response->getResultCode(),
        );
        self::assertNull($done->controls()->get(Control::OID_SORTING_RESPONSE));
    }

    public function test_no_sort_control_does_not_append_sorting_response_control(): void
    {
        $message = $this->makeSearchMessage(size: 10);

        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware());

        $this->drive(
            $this->subject,
            $message,
        );

        self::assertNull(
            $this->doneMessage()->controls()->get(Control::OID_SORTING_RESPONSE),
        );
    }

    public function test_matched_dn_from_exception_is_used_in_SearchResultDone_when_access_control_allows(): void
    {
        $matchedDn = new Dn('dc=foo,dc=bar');
        $matchedEntry = Entry::create('dc=foo,dc=bar');

        $message = $this->makeSearchMessage(size: 10);

        $this->mockBackend
            ->method('search')
            ->willThrowException(new OperationException(
                'No such object.',
                ResultCode::NO_SUCH_OBJECT,
                null,
                $matchedDn,
            ));
        $this->mockBackend
            ->method('get')
            ->willReturn($matchedEntry);

        $this->drive(
            $this->subject,
            $message,
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $done);
        self::assertSame(
            ResultCode::NO_SUCH_OBJECT,
            $done->getResultCode(),
        );
        self::assertSame(
            'dc=foo,dc=bar',
            $done->getDn()->toString(),
        );
    }

    public function test_matched_dn_is_dropped_when_access_control_hides_ancestor_on_paged_search(): void
    {
        $matchedDn = new Dn('dc=foo,dc=bar');
        $matchedEntry = Entry::create('dc=foo,dc=bar');

        $message = $this->makeSearchMessage(size: 10);

        $this->mockBackend
            ->method('search')
            ->willThrowException(new OperationException(
                'No such object.',
                ResultCode::NO_SUCH_OBJECT,
                null,
                $matchedDn,
            ));
        $this->mockBackend
            ->method('get')
            ->willReturn($matchedEntry);

        $subject = $this->makeHandler($this->showingOnly());

        $this->drive(
            $subject,
            $message,
        );

        $done = $this->doneMessage()->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $done);
        self::assertSame(
            ResultCode::NO_SUCH_OBJECT,
            $done->getResultCode(),
        );
        self::assertSame(
            '',
            $done->getDn()->toString(),
        );
    }

    public function test_a_page_ends_early_with_a_cookie_once_the_identity_has_no_room_for_its_next_entry(): void
    {
        $entries = self::numberedEntries(10);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $subject = $this->makeHandler(
            limits: new SearchLimits(maxSearchPageSize: 10),
            heldResponses: $this->heldResponses(
                100_000,
                3 * HeldResponse::estimate($entries[0]) + 500,
            ),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(size: 10),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            [['cn=1,dc=foo,dc=bar', 'cn=2,dc=foo,dc=bar', 'cn=3,dc=foo,dc=bar'], ResultCode::SUCCESS],
            [$this->entryDNs(), $done->getResultCode()],
        );
        self::assertNotSame(
            '',
            $this->donePagingControl()->getCookie(),
        );
    }

    public function test_pages_after_the_first_keep_a_sorted_window_the_next_page_resumes_within(): void
    {
        $entries = self::numberedEntries(6);
        $window = SortedWindow::of(
            0,
            range(
                1,
                6,
            ),
            true,
        );
        /** @var ArrayObject<int, PageSlice> $slices */
        $slices = new ArrayObject();
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(fn(mixed ...$args): EntryStream => EntryStream::positioned($this->windowedSliceOf(
                $entries,
                $window,
                $this->recordedSlice(
                    $args,
                    $slices,
                ),
            )));
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            100_000,
        ));
        $cookie = '';

        foreach ([1, 2, 3] as $page) {
            $this->drive(
                $subject,
                $this->makeSearchMessage(
                    size: 2,
                    cookie: $cookie,
                ),
            );
            $cookie = $this->donePagingControl()->getCookie();
            $this->sentMessages = [];
        }

        self::assertSame(
            [
                [false, null],
                [true, null],
                [true, $window],
            ],
            array_map(
                static fn(PageSlice $slice): array => [
                    $slice->keepsWindow,
                    $slice->after?->window,
                ],
                $slices->getArrayCopy(),
            ),
        );
    }

    public function test_a_page_its_kept_window_leaves_no_room_for_is_past_the_admin_limit_rather_than_busy(): void
    {
        $entries = [
            ...self::numberedEntries(4),
            Entry::create(
                'cn=5,dc=foo,dc=bar',
                [
                    'cn' => '5',
                    'description' => str_repeat(
                        'x',
                        8_000,
                    ),
                ],
            ),
        ];
        $window = SortedWindow::of(
            0,
            range(
                1,
                5,
            ),
            true,
        );
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(fn(mixed ...$args): EntryStream => EntryStream::positioned($this->windowedSliceOf(
                $entries,
                $window,
                $this->recordedSlice(
                    $args,
                    new ArrayObject(),
                ),
            )));
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            HeldResponse::estimate($entries[4]) + $window->bytes() - 1,
        ));
        $cookie = '';

        for ($pages = 0; $pages < 3; $pages++) {
            $this->sentMessages = [];
            $this->drive(
                $subject,
                $this->makeSearchMessage(
                    size: 2,
                    cookie: $cookie,
                ),
            );
            $cookie = $this->donePagingControl()->getCookie();
        }
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $done->getResultCode(),
        );
    }

    public function test_the_page_after_one_that_ended_early_resumes_from_its_last_entry(): void
    {
        $entries = self::numberedEntries(10);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $subject = $this->makeHandler(
            limits: new SearchLimits(maxSearchPageSize: 10),
            heldResponses: $this->heldResponses(
                100_000,
                3 * HeldResponse::estimate($entries[0]) + 500,
            ),
        );
        $this->drive(
            $subject,
            $this->makeSearchMessage(size: 10),
        );
        $cookie = $this->donePagingControl()->getCookie();
        $this->sentMessages = [];

        $this->drive(
            $subject,
            $this->makeSearchMessage(
                size: 10,
                cookie: $cookie,
            ),
        );

        self::assertSame(
            ['cn=4,dc=foo,dc=bar', 'cn=5,dc=foo,dc=bar', 'cn=6,dc=foo,dc=bar'],
            $this->entryDNs(),
        );
    }

    public function test_a_page_with_no_room_for_its_first_entry_is_busy_and_keeps_its_session_and_cookie(): void
    {
        $entries = self::numberedEntries(3);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $shareLimit = 2 * HeldResponse::estimate($entries[0]);
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            $shareLimit,
        ));
        $this->makeExistingSession();
        $identityConnections = $this->budget->reserveAnyway(
            $shareLimit,
            new BudgetShare(
                '',
                $shareLimit,
            ),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(cookie: 'foo'),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            [ResultCode::BUSY, [], true, 'foo'],
            [
                $done->getResultCode(),
                $this->entryDNs(),
                $this->pagingSessions->has('foo'),
                $this->donePagingControl()->getCookie(),
            ],
        );
    }

    public function test_storage_memory_exhaustion_keeps_the_paging_session_and_cookie(): void
    {
        $this->mockBackend
            ->method('search')
            ->willThrowException(new StorageResourceExhaustedException(DriverFailure::of(7)));
        $this->makeExistingSession();

        $this->drive(
            $this->makeHandler(),
            $this->makeSearchMessage(cookie: 'foo'),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::BUSY,
            $done->getResultCode(),
        );
        self::assertTrue($this->pagingSessions->has('foo'));
        self::assertSame(
            'foo',
            $this->donePagingControl()->getCookie(),
        );
    }

    public function test_a_storage_outage_ends_the_paging_session_and_returns_an_empty_cookie(): void
    {
        $this->mockBackend
            ->method('search')
            ->willThrowException(new StorageIoException('The connection to the database was lost.'));
        $this->makeExistingSession();

        $this->drive(
            $this->makeHandler(),
            $this->makeSearchMessage(cookie: 'foo'),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            [ResultCode::UNAVAILABLE, false, ''],
            [
                $done->getResultCode(),
                $this->pagingSessions->has('foo'),
                $this->donePagingControl()->getCookie(),
            ],
        );
    }

    public function test_a_storage_outage_is_logged_with_what_failed(): void
    {
        $this->mockBackend
            ->method('search')
            ->willThrowException(new StorageIoException('The connection to the database was lost.'));

        $outcome = $this->drive(
            $this->makeHandler(),
            $this->makeSearchMessage(),
        );
        self::assertInstanceOf(
            SearchOperationResult::class,
            $outcome,
        );

        $logger = new RecordingLogger();
        $outcome->record(
            new OperationAuditor(new EventLogger(
                $logger,
                EventLogPolicy::all(),
            )),
            $this->mockToken,
        );

        self::assertSame(
            [StorageIoException::class],
            $logger->valuesOf(
                ServerEvent::OperationFailed,
                EventContext::EXCEPTION_CLASS,
            ),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function pageCookieProvider(): array
    {
        return [
            'the first page' => [''],
            'a later page' => ['foo'],
        ];
    }

    #[DataProvider('pageCookieProvider')]
    public function test_a_failure_to_read_the_policy_in_effect_sends_no_entry_and_leaves_no_session(string $cookie): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...self::numberedEntries(5)));
        $this->mockBackend
            ->method('get')
            ->willThrowException(new StorageIoException('The connection to the database was lost.'));
        $request = $this->makeSearchRequest()->select('pwdPolicySubentry');

        if ($cookie !== '') {
            $this->pagingSessions->add(new PagingSession(
                $this->fingerprintOf($request),
                $cookie,
                PageCursor::afterEntry(1),
            ));
        }

        $this->drive(
            $this->makeHandler(),
            $this->makeSearchMessage(
                size: 2,
                cookie: $cookie,
                searchRequest: $request,
            ),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            [ResultCode::UNAVAILABLE, [], 0, ''],
            [
                $done->getResultCode(),
                $this->entryDNs(),
                $this->pagingSessions->count(),
                $this->donePagingControl()->getCookie(),
            ],
        );
    }

    public function test_a_first_page_refused_as_busy_returns_an_empty_cookie(): void
    {
        $entries = self::numberedEntries(3);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $shareLimit = 2 * HeldResponse::estimate($entries[0]);
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            $shareLimit,
        ));
        $identityConnections = $this->budget->reserveAnyway(
            $shareLimit,
            new BudgetShare(
                '',
                $shareLimit,
            ),
        );

        $this->drive(
            $subject,
            $this->makeSearchMessage(),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            [ResultCode::BUSY, ''],
            [
                $done->getResultCode(),
                $this->donePagingControl()->getCookie(),
            ],
        );
    }

    public function test_the_cookie_a_busy_page_returns_resumes_where_the_refused_page_would_have_started(): void
    {
        $entries = self::numberedEntries(3);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $shareLimit = 3 * HeldResponse::estimate($entries[0]) + 500;
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            $shareLimit,
        ));
        $this->pagingSessions->add(new PagingSession(
            $this->fingerprintOf($this->makeSearchRequest()),
            'foo',
            PageCursor::afterEntry(1),
        ));
        $identityConnections = $this->budget->reserveAnyway(
            $shareLimit,
            new BudgetShare(
                '',
                $shareLimit,
            ),
        );
        $this->drive(
            $subject,
            $this->makeSearchMessage(cookie: 'foo'),
        );
        $cookie = $this->donePagingControl()->getCookie();
        unset($identityConnections);
        $this->sentMessages = [];

        $this->drive(
            $subject,
            $this->makeSearchMessage(cookie: $cookie),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            [ResultCode::SUCCESS, ['cn=2,dc=foo,dc=bar', 'cn=3,dc=foo,dc=bar']],
            [
                $done->getResultCode(),
                $this->entryDNs(),
            ],
        );
    }

    public function test_an_entry_larger_than_the_identity_may_hold_is_refused_as_past_the_admin_limit(): void
    {
        $entries = self::numberedEntries(3);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            HeldResponse::estimate($entries[0]) - 1,
        ));

        $this->drive(
            $subject,
            $this->makeSearchMessage(),
        );
        $done = $this->doneMessage()->getResponse();

        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $done->getResultCode(),
        );
    }

    public function test_what_a_page_holds_is_counted_until_the_page_is_written(): void
    {
        $entries = self::numberedEntries(3);
        $this->mockBackend
            ->method('search')
            ->willReturnCallback($this->sliceAware(...$entries));
        $subject = $this->makeHandler(heldResponses: $this->heldResponses(
            100_000,
            100_000,
        ));
        $message = $this->makeSearchMessage();

        $stream = $subject->handleRequest(
            $message,
            $this->mockToken,
        );
        $heldBeforeWriting = $this->budget->held();
        $this->write(
            $stream,
            $message,
        );
        unset($stream);

        self::assertSame(
            [3 * HeldResponse::estimate($entries[0]), 0],
            [$heldBeforeWriting, $this->budget->held()],
        );
    }

    /**
     * @return list<Entry>
     */
    private static function numberedEntries(int $count): array
    {
        $entries = [];
        for ($i = 1; $i <= $count; $i++) {
            $entries[] = Entry::create(
                "cn=$i,dc=foo,dc=bar",
                ['cn' => (string) $i],
            );
        }

        return $entries;
    }

    private function drive(
        ServerPagingHandler $subject,
        LdapMessageRequest $message,
    ): OperationResult {
        return $this->write(
            $subject->handleRequest(
                $message,
                $this->mockToken,
            ),
            $message,
        );
    }

    private function write(
        ResponseStream $stream,
        LdapMessageRequest $message,
    ): OperationResult {
        return (new ResponseWriter(
            $this->mockQueue,
            new SignalPoller(
                new DecodeFailureResponder(
                    $this->mockQueue,
                    new ServerAuthorization(new AuthSettings()),
                ),
                new OutOfSequenceResponder(
                    $this->mockQueue,
                    new ServerAuthorization(new AuthSettings()),
                ),
            ),
        ))->write(
            $stream,
            $message->getMessageId(),
        );
    }

    /**
     * Rules that let anyone search every entry but the given ones.
     */
    private function hiding(Entry ...$hidden): AccessControlInterface
    {
        return new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                ...array_map(
                    static fn(Entry $entry): OperationRule => OperationRule::deny(
                        Subject::anyone(),
                        Target::dn($entry->getDn()->toString()),
                    ),
                    $hidden,
                ),
                OperationRule::allow(Subject::anyone()),
            ],
        ));
    }

    /**
     * Rules that let anyone search just the given entries, and no entry at all when none is given.
     */
    private function showingOnly(Entry ...$shown): AccessControlInterface
    {
        return new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: array_map(
                static fn(Entry $entry): OperationRule => OperationRule::allow(
                    Subject::anyone(),
                    Target::dn($entry->getDn()->toString()),
                ),
                $shown,
            ),
        ));
    }

    private function makeHandler(
        ?AccessControlInterface $accessControl = null,
        ?SearchLimits $limits = null,
        ?FilterEvaluatorInterface $filterEvaluator = null,
        ?ReadBackendInterface $backend = null,
        ?HeldResponses $heldResponses = null,
    ): ServerPagingHandler {
        $accessControl ??= $this->mockAccessControl;
        $limits ??= new SearchLimits();
        $backend ??= $this->mockBackend;
        $heldResponses ??= $this->heldResponses(
            0,
            0,
        );

        return new ServerPagingHandler(
            matchedDnFilter: new MatchedDnFilter(
                $backend,
                $accessControl,
            ),
            sessions: new PagingSessionTracker(
                $this->pagingSessions,
                $heldResponses,
                $limits->maxPagingSessions() ?? 0,
            ),
            schema: $this->schema,
            pageFiller: new PageFiller(
                $backend,
                $this->fromContainer(
                    SearchResultGateFactory::class,
                    [
                        AccessControlInterface::class => $accessControl,
                        FilterEvaluatorInterface::class => $filterEvaluator ?? $this->mockFilterEvaluator,
                    ],
                ),
                $heldResponses,
                $limits,
            ),
            withheldSortKeys: $this->fromContainer(
                WithheldSortKeyFilter::class,
                [AccessControlInterface::class => $accessControl],
            ),
            effectivePolicy: $this->fromContainer(
                EffectivePolicyAttribute::class,
                [
                    AccessControlInterface::class => $accessControl,
                    ReadBackendInterface::class => $backend,
                ],
            ),
        );
    }

    /**
     * What the connection's pages may hold: the process limit and the identity's share, or 0 for no limit.
     */
    private function heldResponses(
        int $limit,
        int $shareLimit,
    ): HeldResponses {
        $share = new IdentityShare(
            $this->authorization,
            $shareLimit,
        );

        return new HeldResponses(
            $this->budget,
            $limit,
            $share,
            new HeldRequests(
                $this->budget,
                $limit,
                $share,
            ),
        );
    }

    /**
     * A search that honours the slice the way real storage does, keying entries by their position.
     *
     * @return callable(mixed...): EntryStream
     */
    private function sliceAware(Entry ...$entries): callable
    {
        return fn(mixed ...$args): EntryStream => EntryStream::positioned($this->sliceOf(
            array_values($entries),
            self::readOptionsIn($args)?->slice,
            self::readOptionsIn($args)?->limits,
        ));
    }

    /**
     * @param list<Entry> $entries
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     * @throws OperationException
     */
    private function sliceOf(
        array $entries,
        ?PageSlice $slice,
        ?SearchLimits $limits = null,
    ): Generator {
        $after = $slice?->after->position ?? 0;
        $cursor = $slice?->after;
        $lookthrough = $limits?->maxSearchLookthrough() ?? 0;
        $taken = 0;
        $hasMore = false;

        foreach ($entries as $index => $entry) {
            $key = $index + 1;

            if ($key <= $after) {
                continue;
            }

            if ($slice !== null && $taken >= $slice->limit) {
                $hasMore = true;

                break;
            }

            // Storage refuses a candidate past the lookthrough rather than handing it over.
            if ($lookthrough > 0 && $taken >= $lookthrough) {
                throw new OperationException(
                    'Administrative limit exceeded.',
                    ResultCode::ADMIN_LIMIT_EXCEEDED,
                );
            }

            $taken++;
            $cursor = PageCursor::afterEntry($key);

            yield new FetchedEntry($entry, $cursor);
        }

        return new FetchedBatch(
            $taken,
            $cursor,
            $hasMore,
        );
    }

    /**
     * The slice a search was asked for, recorded as it arrives.
     *
     * @param array<array-key, mixed> $args
     * @param ArrayObject<int, PageSlice> $slices
     */
    private function recordedSlice(
        array $args,
        ArrayObject $slices,
    ): PageSlice {
        $slice = self::readOptionsIn($args)?->slice;
        self::assertInstanceOf(
            PageSlice::class,
            $slice,
        );
        $slices[] = $slice;

        return $slice;
    }

    /**
     * The read options a mocked search was called with.
     *
     * @param array<array-key, mixed> $args
     */
    private static function readOptionsIn(array $args): ?SearchReadOptions
    {
        return array_values(array_filter(
            $args,
            static fn(mixed $arg): bool => $arg instanceof SearchReadOptions,
        ))[0] ?? null;
    }

    /**
     * A sorted read that resumes by position, keeping the window in each cursor when the slice asks it to.
     *
     * @param list<Entry> $entries
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function windowedSliceOf(
        array $entries,
        SortedWindow $window,
        PageSlice $slice,
    ): Generator {
        $from = $slice->after->position ?? 0;
        $cursor = $slice->after;
        $taken = 0;
        $remaining = array_slice(
            $entries,
            $from,
        );

        foreach ($remaining as $entry) {
            if ($taken >= $slice->limit) {
                return new FetchedBatch(
                    $taken,
                    $cursor,
                    true,
                );
            }
            $taken++;
            $cursor = PageCursor::afterSorted(
                $from + $taken,
                $slice->keepsWindow
                    ? $window
                    : null,
                $from + $taken,
            );

            yield new FetchedEntry(
                $entry,
                $cursor,
            );
        }

        return new FetchedBatch(
            $taken,
            $cursor,
        );
    }

    /**
     * @return list<LdapMessageResponse>
     */
    private function entryMessages(): array
    {
        return array_values(array_filter(
            $this->sentMessages,
            static fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry,
        ));
    }

    /**
     * @return list<string>
     */
    private function entryDNs(): array
    {
        return array_map(
            static fn(LdapMessageResponse $message): string => $message->getResponse() instanceof SearchResultEntry
                ? $message->getResponse()->getEntry()->getDn()->toString()
                : '',
            $this->entryMessages(),
        );
    }

    private function doneMessage(): LdapMessageResponse
    {
        foreach ($this->sentMessages as $message) {
            if ($message->getResponse() instanceof SearchResultDone) {
                return $message;
            }
        }

        self::fail('No SearchResultDone message was sent.');
    }

    private function donePagingControl(): PagingControl
    {
        $paging = $this->doneMessage()->controls()->get(Control::OID_PAGING);
        self::assertInstanceOf(PagingControl::class, $paging);

        return $paging;
    }

    /**
     * A session left unfinished by a first page of the default search.
     */
    private function makeExistingSession(): PagingSession
    {
        $session = new PagingSession(
            $this->fingerprintOf($this->makeSearchRequest()),
            'foo',
            PageCursor::afterEntry(0),
        );
        $this->pagingSessions->add($session);

        return $session;
    }

    private function fingerprintOf(SearchRequest $searchRequest): string
    {
        return (new PagingRequestFingerprint())->of(new PagingRequest(
            new PagingControl(10, ''),
            $searchRequest,
            new ControlBag(),
        ));
    }

    private function makeSearchMessage(
        int $size = 10,
        string $cookie = '',
        ?SearchRequest $searchRequest = null,
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            2,
            $searchRequest ?? $this->makeSearchRequest(),
            new PagingControl($size, $cookie),
        );
    }

    private function makeSearchRequest(string $filter = '(foo=bar)'): SearchRequest
    {
        return (new SearchRequest(Filters::raw($filter)))
            ->base('dc=foo,dc=bar');
    }
}
