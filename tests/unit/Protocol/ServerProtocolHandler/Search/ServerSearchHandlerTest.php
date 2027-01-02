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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessage;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchHandler;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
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
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ServerSearchHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private ServerSearchHandler $subject;

    private ServerQueue&MockObject $mockQueue;

    private ReadBackendInterface&MockObject $mockBackend;

    private FilterEvaluatorInterface&MockObject $mockFilterEvaluator;

    private AccessControlInterface&MockObject $mockAccessControl;

    private TokenInterface&MockObject $mockToken;

    private Schema $schema;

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
        $this->schema = SchemaResource::Core
            ->load()
            ->merge(SchemaResource::Nis->load());
        $this->sentMessages = [];

        $this->mockAccessControl
            ->method('readScope')
            ->willReturn(new UnrestrictedReadScope());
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

        $this->subject = $this->makeHandler($this->mockAccessControl);
    }

    public function test_it_lets_storage_read_only_DNs_for_matches_when_no_attributes_are_requested(): void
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
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            new LdapMessageRequest(
                2,
                (new SearchRequest(
                    Filters::present('cn'),
                    SearchRequest::ATTRIBUTES_NONE,
                ))->base('dc=foo,dc=bar')->useSubtreeScope(),
            ),
        );
    }

    public function test_a_dn_only_base_search_skips_checking_visibility_of_every_entry(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope->expects(self::never())->method('isEveryEntryVisible');
        $access = $this->createStub(AccessControlInterface::class);
        $access->method('readScope')->willReturn($scope);
        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->makeHandler($access),
            new LdapMessageRequest(
                2,
                (new SearchRequest(
                    Filters::present('cn'),
                    SearchRequest::ATTRIBUTES_NONE,
                ))->base('dc=foo,dc=bar')->useBaseScope(),
            ),
        );
    }

    public function test_it_should_send_entries_from_the_backend_to_the_client(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->with(self::isInstanceOf(SearchRequest::class))
            ->willReturn(EntryStream::of($this->makeGenerator($entry1, $entry2)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $result = $this->drive(
            $this->subject,
            $search,
        );

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(2, new SearchResultEntry($entry2)),
            new LdapMessageResponse(
                2,
                new SearchResultDone(0),
            ),
        ]);
        self::assertInstanceOf(SearchOperationResult::class, $result);
        self::assertSame(
            OperationOutcome::Succeeded,
            $result->outcome(),
        );
    }

    public function test_it_rejects_an_extensible_match_that_names_no_attribute(): void
    {
        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        self::expectExceptionObject(new OperationException(
            'An extensible match must name an attribute type.',
            ResultCode::INAPPROPRIATE_MATCHING,
        ));

        $this->subject->handleRequest(
            new LdapMessageRequest(
                2,
                self::searchRequest()->setFilter(
                    Filters::extensible(null, 'secret', 'caseIgnoreMatch'),
                ),
            ),
            $this->mockToken,
        );
    }

    public function test_it_accepts_an_extensible_match_that_names_an_attribute(): void
    {
        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->subject->handleRequest(
            new LdapMessageRequest(
                2,
                self::searchRequest()->setFilter(
                    Filters::extensible('cn', 'secret', 'caseIgnoreMatch'),
                ),
            ),
            $this->mockToken,
        );
    }

    #[DataProvider('outOfRangeParameterProvider')]
    public function test_it_rejects_a_search_parameter_outside_its_permitted_range(
        SearchRequest $request,
        string $expectedMessage,
    ): void {
        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        self::expectExceptionObject(new OperationException(
            $expectedMessage,
            ResultCode::PROTOCOL_ERROR,
        ));

        $this->subject->handleRequest(
            new LdapMessageRequest(
                2,
                $request,
            ),
            $this->mockToken,
        );
    }

    public static function outOfRangeParameterProvider(): Generator
    {
        yield 'a scope above the enumeration' => [
            self::searchRequest()->setScope(3),
            'The search scope requested is not supported.',
        ];
        yield 'a negative scope' => [
            self::searchRequest()->setScope(-1),
            'The search scope requested is not supported.',
        ];
        yield 'an alias value above the enumeration' => [
            self::searchRequest()->setDereferenceAliases(4),
            'The alias dereferencing value requested is not valid.',
        ];
        yield 'a negative alias value' => [
            self::searchRequest()->setDereferenceAliases(-1),
            'The alias dereferencing value requested is not valid.',
        ];
        yield 'a negative size limit' => [
            self::searchRequest()->setSizeLimit(-1),
            'The size limit requested is outside the permitted range.',
        ];
        yield 'a size limit above maxInt' => [
            self::searchRequest()->setSizeLimit(LdapMessage::MAX_INT + 1),
            'The size limit requested is outside the permitted range.',
        ];
        yield 'a negative time limit' => [
            self::searchRequest()->setTimeLimit(-1),
            'The time limit requested is outside the permitted range.',
        ];
        yield 'a time limit above maxInt' => [
            self::searchRequest()->setTimeLimit(LdapMessage::MAX_INT + 1),
            'The time limit requested is outside the permitted range.',
        ];
    }

    /**
     * Scope 3 is the subordinate scope the extensible enumeration anticipates, so it is well formed but unsupported.
     */
    public function test_it_accepts_every_scope_it_supports(): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(fn(): EntryStream => EntryStream::of($this->makeGenerator()));

        foreach (SearchRequest::SUPPORTED_SCOPES as $scope) {
            $result = $this->drive(
                $this->subject,
                new LdapMessageRequest(
                    2,
                    self::searchRequest()->setScope($scope),
                ),
            );

            self::assertSame(
                OperationOutcome::Succeeded,
                $result->outcome(),
            );
        }
    }

    public function test_entry_stripped_by_acl_is_excluded_when_it_no_longer_matches_filter(): void
    {
        $entry = Entry::create('dc=foo,dc=bar', ['userPassword' => 'secret', 'cn' => 'foo']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('userPassword')))->base('dc=foo,dc=bar'),
        );

        $subject = $this->makeHandler($this->withholding('userPassword'));

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(false);

        $this->drive(
            $subject,
            $search,
        );

        $this->assertSentMessages([
            new LdapMessageResponse(
                2,
                new SearchResultDone(0),
            ),
        ]);
    }

    public function test_it_lets_an_operation_exception_from_the_backend_bubble(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal(
                'foo',
                'bar',
            )))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->method('search')
            ->willThrowException(
                new OperationException(
                    "Fail",
                    ResultCode::OPERATIONS_ERROR,
                ),
            );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OPERATIONS_ERROR);

        $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );
    }

    public function test_it_should_return_size_limit_exceeded_with_partial_results_when_limit_is_hit(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))
                ->base('dc=foo,dc=bar')
                ->sizeLimit(1),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry1, $entry2)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->drive($this->subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(
                2,
                new SearchResultDone(ResultCode::SIZE_LIMIT_EXCEEDED),
            ),
        ]);
    }

    public function test_it_should_succeed_when_matches_equal_the_size_limit_exactly(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))
                ->base('dc=foo,dc=bar')
                ->sizeLimit(1),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry1)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->drive($this->subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(2, new SearchResultDone(0)),
        ]);
    }

    public function test_it_should_not_enforce_size_limit_when_zero(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))
                ->base('dc=foo,dc=bar')
                ->sizeLimit(0),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry1, $entry2)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->drive($this->subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(2, new SearchResultEntry($entry2)),
            new LdapMessageResponse(2, new SearchResultDone(0)),
        ]);
    }

    public function test_server_max_search_size_applies_when_client_requests_no_limit(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))
                ->base('dc=foo,dc=bar')
                ->sizeLimit(0),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry1, $entry2)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $subject = $this->makeHandler(
            $this->mockAccessControl,
            new SearchLimits(maxSearchSize: 1),
        );
        $this->drive($subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(2, new SearchResultDone(ResultCode::SIZE_LIMIT_EXCEEDED)),
        ]);
    }

    public function test_client_size_limit_is_used_when_below_server_max(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))
                ->base('dc=foo,dc=bar')
                ->sizeLimit(1),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry1, $entry2)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $subject = $this->makeHandler(
            $this->mockAccessControl,
            new SearchLimits(maxSearchSize: 5),
        );
        $this->drive($subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(2, new SearchResultDone(ResultCode::SIZE_LIMIT_EXCEEDED)),
        ]);
    }

    public function test_server_max_search_size_caps_client_limit_when_exceeded(): void
    {
        $entry1 = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);
        $entry2 = Entry::create('dc=bar,dc=foo', ['cn' => 'bar']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))
                ->base('dc=foo,dc=bar')
                ->sizeLimit(5),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry1, $entry2)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $subject = $this->makeHandler(
            $this->mockAccessControl,
            new SearchLimits(maxSearchSize: 1),
        );
        $this->drive($subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry1)),
            new LdapMessageResponse(2, new SearchResultDone(ResultCode::SIZE_LIMIT_EXCEEDED)),
        ]);
    }

    public function test_it_should_send_a_successful_SearchResultDone_when_no_entries_match(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        $this->assertSentMessages([
            new LdapMessageResponse(
                2,
                new SearchResultDone(0),
            ),
        ]);
    }

    public function test_it_should_suppress_an_entry_the_identity_may_not_see(): void
    {
        $entry1 = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo'],
        );
        $entry2 = Entry::create(
            'dc=bar,dc=foo',
            ['cn' => 'bar'],
        );

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('foo', 'bar')))->base('dc=foo,dc=bar'),
        );

        $accessControl = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(
                    Subject::anyone(),
                    Target::dn('dc=foo,dc=bar'),
                ),
                OperationRule::allow(Subject::anyone()),
            ],
        ));

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator(
                $entry1,
                $entry2,
            )));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $subject = $this->makeHandler($accessControl);
        $this->drive($subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(2, new SearchResultEntry($entry2)),
            new LdapMessageResponse(
                2,
                new SearchResultDone(0),
            ),
        ]);
    }

    public function test_it_should_skip_entry_when_filter_no_longer_matches_after_acl_stripping(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo', 'secret' => 'val'],
        );

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('secret', 'val')))->base('dc=foo,dc=bar'),
        );

        $accessControl = $this->withholding('secret');

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturnCallback(static fn(Entry $e): bool => $e === $entry);

        $subject = $this->makeHandler($accessControl);
        $this->drive($subject, $search);

        $this->assertSentMessages([
            new LdapMessageResponse(
                2,
                new SearchResultDone(0),
            ),
        ]);
    }

    public function test_abandon_mid_stream_stops_entries_and_sends_no_response(): void
    {
        $entries = array_map(
            static fn(int $i): Entry => Entry::create("cn=$i,dc=foo,dc=bar"),
            range(1, 51),
        );

        $abandonSignal = new LdapMessageRequest(3, new AbandonRequest(2));

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator(...$entries)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->mockQueue
            ->method('readWaitingRequest')
            ->willReturn($abandonSignal);

        $this->drive($this->subject, $search);

        $sentDone = array_filter(
            $this->sentMessages,
            static fn(LdapMessageResponse $r): bool => $r->getResponse() instanceof SearchResultDone,
        );

        self::assertEmpty($sentDone);
    }

    public function test_unbind_mid_stream_stops_entries_and_sends_no_response(): void
    {
        $entries = array_map(
            static fn(int $i): Entry => Entry::create("cn=$i,dc=foo,dc=bar"),
            range(1, 51),
        );

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator(...$entries)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->mockQueue
            ->method('readWaitingRequest')
            ->willReturn(new LdapMessageRequest(3, new UnbindRequest()));

        $this->drive($this->subject, $search);

        $sentEntries = array_filter(
            $this->sentMessages,
            static fn(LdapMessageResponse $r): bool => $r->getResponse() instanceof SearchResultEntry,
        );
        $sentDone = array_filter(
            $this->sentMessages,
            static fn(LdapMessageResponse $r): bool => $r->getResponse() instanceof SearchResultDone,
        );

        self::assertEmpty($sentDone);
        self::assertLessThan(
            count($entries),
            count($sentEntries),
        );
    }

    public function test_an_undecodable_message_mid_stream_is_answered_without_ending_the_session(): void
    {
        $entries = array_map(
            static fn(int $i): Entry => Entry::create("cn=$i,dc=foo,dc=bar"),
            range(1, 51),
        );

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator(...$entries)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        // A message whose envelope parsed and whose body did not, arriving while the stream is running.
        $this->mockQueue
            ->method('readWaitingRequest')
            ->willThrowException(new MessageDecodeException(
                messageId: 3,
                protocolOpTag: 3,
                message: 'The search request is malformed',
            ));

        $this->drive($this->subject, $search);

        $sentDone = array_filter(
            $this->sentMessages,
            static fn(LdapMessageResponse $r): bool => $r->getResponse() instanceof SearchResultDone,
        );

        // The search still completes, and the malformed message is answered rather than ending the session.
        self::assertCount(
            count($entries),
            array_filter(
                $this->sentMessages,
                static fn(LdapMessageResponse $r): bool => $r->getResponse() instanceof SearchResultEntry,
            ),
        );
        self::assertNotEmpty($sentDone);
    }

    public function test_cancel_mid_stream_stops_entries_and_sends_canceled_plus_success(): void
    {
        $entries = array_map(
            static fn(int $i): Entry => Entry::create("cn=$i,dc=foo,dc=bar"),
            range(1, 51),
        );

        $cancelSignal = new LdapMessageRequest(3, new CancelRequest(2));

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator(...$entries)));

        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->mockQueue
            ->method('readWaitingRequest')
            ->willReturn($cancelSignal);

        $this->drive($this->subject, $search);

        $nonEntryMessages = array_values(array_filter(
            $this->sentMessages,
            static fn(LdapMessageResponse $r): bool => !$r->getResponse() instanceof SearchResultEntry,
        ));

        self::assertEquals(
            [
                new LdapMessageResponse(
                    2,
                    new SearchResultDone(ResultCode::CANCELED),
                ),
                new LdapMessageResponse(
                    3,
                    new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
                ),
            ],
            $nonEntryMessages,
        );
    }

    public function test_a_cancel_a_read_finds_while_it_sends_nothing_ends_the_search_canceled(): void
    {
        $this->readFindingASignal(new LdapMessageRequest(
            3,
            new CancelRequest(2),
        ));

        self::assertEquals(
            [
                new LdapMessageResponse(
                    2,
                    new SearchResultDone(ResultCode::CANCELED),
                ),
                new LdapMessageResponse(
                    3,
                    new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
                ),
            ],
            array_values(array_filter(
                $this->sentMessages,
                static fn(LdapMessageResponse $r): bool => !$r->getResponse() instanceof SearchResultEntry,
            )),
        );
    }

    public function test_an_abandon_a_read_finds_while_it_sends_nothing_ends_the_search_without_a_response(): void
    {
        $this->readFindingASignal(new LdapMessageRequest(
            3,
            new AbandonRequest(2),
        ));

        self::assertSame(
            [],
            array_values(array_filter(
                $this->sentMessages,
                static fn(LdapMessageResponse $r): bool => !$r->getResponse() instanceof SearchResultEntry,
            )),
        );
    }

    public function test_a_read_stopped_with_no_signal_held_is_not_ended_as_a_success(): void
    {
        $this->expectException(OperationSignalledException::class);

        $this->readFindingASignal(null);
    }

    public function test_non_critical_unsupported_control_does_not_cause_an_error(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new Control('1.2.3.4.5', criticality: false),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        $this->assertSentMessages([
            new LdapMessageResponse(
                2,
                new SearchResultDone(ResultCode::SUCCESS),
            ),
        ]);
    }

    public function test_sort_control_appends_sorting_response_control_to_done_message(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('cn')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        $done = end($this->sentMessages);
        self::assertInstanceOf(LdapMessageResponse::class, $done);
        $sortControl = $done->controls()->get(Control::OID_SORTING_RESPONSE);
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
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        $done = end($this->sentMessages);
        self::assertInstanceOf(LdapMessageResponse::class, $done);
        $sortControl = $done->controls()->get(Control::OID_SORTING_RESPONSE);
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

    public function test_sort_by_attribute_without_ordering_rule_is_refused(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('userPassword')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $this->sortResultOf(),
        );
    }

    public function test_a_sort_key_withheld_from_the_identity_never_reaches_storage(): void
    {
        $readable = SortKey::ascending('cn');
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(
                SortKey::ascending('sn'),
                $readable,
            ),
        );
        $sortedOn = null;
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
            ) use (&$sortedOn): EntryStream {
                $sortedOn = $controls->get(Control::OID_SORTING);

                return EntryStream::of($this->makeGenerator());
            });

        $this->drive(
            $this->makeHandler(new RuleBasedAccessControl(AclRules::fromEmpty(
                operations: [OperationRule::allow(Subject::anyone())],
                filters: [FilterAccessRule::deny(
                    Subject::anyone(),
                    'sn',
                )],
            ))),
            $search,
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

    public function test_sort_by_an_integer_type_with_no_ordering_rule_reports_success(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('uidNumber')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->sortResultOf(),
        );
    }

    public function test_sort_by_an_ordered_attribute_is_unaffected_by_a_backlink_in_the_filter(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::equal('memberOf', 'cn=admins,dc=foo,dc=bar')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('sn')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->sortResultOf(),
        );
    }

    public function test_sort_by_a_linked_attribute_is_refused(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('member')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $this->sortResultOf(),
        );
    }

    public function test_sort_by_a_backlink_is_refused(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('memberOf')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $this->sortResultOf(),
        );
    }

    /**
     * RFC 2891 §2: success promises the requested order, so a rule the stored order cannot provide is refused.
     */
    public function test_sort_by_a_rule_the_stored_order_cannot_provide_reports_inappropriate_matching(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('cn', '2.5.13.6')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::INAPPROPRIATE_MATCHING,
            $this->sortResultOf(),
        );
    }

    public function test_sort_by_a_rule_the_stored_order_provides_reports_success(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('cn', 'caseIgnoreOrderingMatch')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->sortResultOf(),
        );
    }

    #[DataProvider('storedOrderProvider')]
    public function test_a_sort_succeeds_only_when_the_stored_order_is_the_one_asked_for(
        SortKey $sortKey,
        int $expected,
    ): void {
        $this->schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.50',
            names: ['exactOrderedIgnoringCase'],
            equalityOid: MatchingRuleOid::OID_CASE_EXACT_MATCH,
            orderingOid: MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        ));
        $this->schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.51',
            names: ['orderedWithNoEquality'],
            orderingOid: MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        ));
        $this->schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.52',
            names: ['binaryIgnoringCase'],
            equalityOid: MatchingRuleOid::OID_CASE_IGNORE_IA5_MATCH,
            orderingOid: MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_OCTET_STRING,
        ));
        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            new LdapMessageRequest(
                2,
                (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
                new SortingControl($sortKey),
            ),
        );

        self::assertSame(
            $expected,
            $this->sortResultOf(),
        );
    }

    /**
     * @return Generator<string, array{SortKey, int}>
     */
    public static function storedOrderProvider(): Generator
    {
        yield 'an own rule that differs from the equality rule' => [
            SortKey::ascending('exactOrderedIgnoringCase'),
            ResultCode::INAPPROPRIATE_MATCHING,
        ];
        yield 'an own rule on text with no equality rule' => [
            SortKey::ascending('orderedWithNoEquality'),
            ResultCode::SUCCESS,
        ];
        yield 'a case-insensitive rule on text that declares no rules' => [
            SortKey::ascending(
                'facsimileTelephoneNumber',
                MatchingRuleOid::NAME_CASE_IGNORE_ORDERING_MATCH,
            ),
            ResultCode::SUCCESS,
        ];
        yield 'an own rule on binary data with an equality rule that ignores case' => [
            SortKey::ascending('binaryIgnoringCase'),
            ResultCode::SUCCESS,
        ];
        yield 'a case-insensitive rule on binary data with no equality rule' => [
            SortKey::ascending(
                'jpegPhoto',
                MatchingRuleOid::NAME_CASE_IGNORE_ORDERING_MATCH,
            ),
            ResultCode::INAPPROPRIATE_MATCHING,
        ];
    }

    /**
     * Numeric ordering is available whatever form the stored key holds, since values compare as numbers.
     */
    public function test_sort_by_integer_ordering_on_a_text_attribute_reports_success(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('employeeNumber', '2.5.13.15')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->sortResultOf(),
        );
    }

    public function test_a_repeated_sort_key_attribute_reports_unwilling_to_perform(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(
                SortKey::ascending('cn'),
                SortKey::descending('CN'),
            ),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        $done = end($this->sentMessages);
        self::assertInstanceOf(LdapMessageResponse::class, $done);
        $sortControl = $done->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortControl,
        );
        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $sortControl->getResult(),
        );
    }

    public function test_an_unsortable_critical_sort_fails_the_search_and_returns_no_entries(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            (new SortingControl(SortKey::ascending('bogusAttr')))->setCriticality(true),
        );

        $this->mockBackend
            ->expects(self::never())
            ->method('search');

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertCount(
            1,
            $this->sentMessages,
            'No entries may be returned when a critical sort cannot be honored.',
        );

        $done = end($this->sentMessages);
        self::assertInstanceOf(LdapMessageResponse::class, $done);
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

    public function test_an_unsortable_non_critical_sort_still_returns_entries(): void
    {
        $entry = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);

        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator($entry)));
        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertCount(
            2,
            $this->sentMessages,
        );
    }

    public function test_an_unsortable_non_critical_sort_is_not_passed_to_the_backend(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->with(
                self::anything(),
                self::anything(),
                self::callback(static fn(ControlBag $controls): bool => !$controls->has(Control::OID_SORTING)),
            )
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::NO_SUCH_ATTRIBUTE,
            $this->sortResultOf(),
        );
    }

    public function test_a_sort_that_can_be_performed_is_passed_to_the_backend(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('cn')),
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('search')
            ->with(
                self::anything(),
                self::anything(),
                self::callback(static fn(ControlBag $controls): bool => $controls->has(Control::OID_SORTING)),
            )
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->sortResultOf(),
        );
    }

    public function test_no_sort_control_does_not_append_sorting_response_control(): void
    {
        $search = new LdapMessageRequest(
            2,
            (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
        );

        $this->mockBackend
            ->method('search')
            ->willReturn(EntryStream::of($this->makeGenerator()));

        $this->drive(
            $this->subject,
            $search,
        );

        $done = end($this->sentMessages);
        self::assertInstanceOf(LdapMessageResponse::class, $done);
        self::assertNull($done->controls()->get(Control::OID_SORTING_RESPONSE));
    }

    private static function searchRequest(): SearchRequest
    {
        return (new SearchRequest(Filters::equal('foo', 'bar')))
            ->base('dc=foo,dc=bar');
    }

    /**
     * Rules that let anyone search but withhold the named attribute from every result.
     */
    private function withholding(string $attribute): AccessControlInterface
    {
        return new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(Subject::anyone())],
            attributes: [AttributeRule::deny(
                Subject::anyone(),
                Target::any(),
                $attribute,
            )->forRead()],
        ));
    }

    private function makeHandler(
        AccessControlInterface $accessControl,
        ?SearchLimits $limits = null,
    ): ServerSearchHandler {
        return new ServerSearchHandler(
            backend: $this->mockBackend,
            gateFactory: $this->fromContainer(
                SearchResultGateFactory::class,
                [
                    AccessControlInterface::class => $accessControl,
                    FilterEvaluatorInterface::class => $this->mockFilterEvaluator,
                ],
            ),
            schema: $this->schema,
            withheldSortKeys: $this->fromContainer(
                WithheldSortKeyFilter::class,
                [AccessControlInterface::class => $accessControl],
            ),
            effectivePolicy: $this->fromContainer(EffectivePolicyAttribute::class),
            limits: $limits ?? new SearchLimits(),
        );
    }

    /**
     * Drives the handler's stream through the writer so it flushes and polls for cancellation.
     */
    private function drive(
        ServerSearchHandler $subject,
        LdapMessageRequest $search,
    ): OperationResult {
        $stream = $subject->handleRequest(
            $search,
            $this->mockToken,
        );

        return (new ResponseWriter(
            $this->mockQueue,
            new SignalPoller(
                new DecodeFailureResponder(
                    $this->mockQueue,
                    new SessionIdentity(),
                ),
                new OutOfSequenceResponder(
                    $this->mockQueue,
                    new SessionIdentity(),
                ),
            ),
        ))->write(
            $stream,
            $search->getMessageId(),
        );
    }

    private function makeGenerator(Entry ...$entries): Generator
    {
        yield from $entries;
    }

    /**
     * Searches a backend whose read, after one entry, finds the signal itself and stops, as storage polling would.
     */
    private function readFindingASignal(?LdapMessageRequest $signal): void
    {
        $this->mockBackend
            ->method('search')
            ->willReturnCallback(fn(
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls,
                SearchReadOptions $read,
            ): EntryStream => EntryStream::of($this->stoppedBy(
                $read->signal,
                $signal,
            )));
        $this->mockFilterEvaluator
            ->method('evaluate')
            ->willReturn(true);

        $this->drive(
            $this->subject,
            new LdapMessageRequest(
                2,
                (new SearchRequest(Filters::present('cn')))->base('dc=foo,dc=bar'),
            ),
        );
    }

    private function stoppedBy(
        OperationSignalInterface $token,
        ?LdapMessageRequest $signal,
    ): Generator {
        yield Entry::create('cn=1,dc=foo,dc=bar');

        self::assertInstanceOf(
            Cancellation::class,
            $token,
        );
        $token->offer($signal);

        throw new OperationSignalledException();
    }

    /**
     * The sortResult the done message carried, failing when no sorting response control was returned.
     */
    private function sortResultOf(): int
    {
        $done = end($this->sentMessages);
        self::assertInstanceOf(LdapMessageResponse::class, $done);

        $sortControl = $done->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortControl,
        );

        return $sortControl->getResult();
    }

    /**
     * @param list<LdapMessageResponse> $expected
     */
    private function assertSentMessages(array $expected): void
    {
        self::assertEquals(
            $expected,
            $this->sentMessages,
        );
    }
}
