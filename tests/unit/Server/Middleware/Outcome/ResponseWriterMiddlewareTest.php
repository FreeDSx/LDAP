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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\Outcome;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use RuntimeException;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\DeleteResponse;
use FreeDSx\Ldap\Operation\Response\ModifyDnResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\MatchedDnFilter;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Middleware\Outcome\ResponseWriterMiddleware;
use FreeDSx\Ldap\Server\Operation\AuditableResult;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use Generator;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\StreamMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Middleware\StubMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Middleware\ThrowingMiddlewareHandler;

final class ResponseWriterMiddlewareTest extends TestCase
{
    private ServerQueue&MockObject $mockQueue;

    private ReadBackendInterface&MockObject $mockBackend;

    private AccessControlInterface&MockObject $mockAccessControl;

    private TokenInterface&MockObject $mockToken;

    private ResponseWriterMiddleware $subject;

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockBackend = $this->createMock(ReadBackendInterface::class);
        $this->mockAccessControl = $this->createMock(AccessControlInterface::class);
        $this->mockToken = $this->createMock(TokenInterface::class);

        $this->mockQueue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $responses): ServerQueue {
                foreach ($responses as $response) {
                    if ($response instanceof LdapMessageResponse) {
                        $this->sent[] = $response;
                    }
                }

                return $this->mockQueue;
            });

        $this->subject = new ResponseWriterMiddleware(
            new ResponseWriter(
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
            ),
            new MatchedDnFilter(
                $this->mockBackend,
                $this->mockAccessControl,
            ),
        );
    }

    public function test_it_resolves_a_successful_outcome_without_rendering_an_error(): void
    {
        $result = OperationOutcomeResult::succeeded();

        $stream = $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=foo,dc=bar')),
            new StubMiddlewareHandler($result),
        );

        self::assertSame(
            $result,
            $stream->outcome(),
        );
        self::assertSame(
            [],
            $this->sent,
        );
    }

    public function test_it_renders_the_response_for_a_thrown_exception_and_does_not_rethrow(): void
    {
        $stream = $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=foo,dc=bar')),
            new ThrowingMiddlewareHandler(new OperationException(
                'Unwilling.',
                ResultCode::UNWILLING_TO_PERFORM,
            )),
        );

        self::assertSame(
            OperationOutcome::Failed,
            $stream->outcome()->outcome(),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $response->getResultCode(),
        );
    }

    public function test_it_answers_a_thrown_failure_with_the_controls_it_carries(): void
    {
        $control = new Control('1.3.6.1.4.1.42.2.27.8.5.1');

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=foo,dc=bar')),
            new ThrowingMiddlewareHandler(new OperationException(
                'Unwilling.',
                ResultCode::UNWILLING_TO_PERFORM,
                controls: new ControlBag($control),
            )),
        );

        self::assertEquals(
            [$control],
            $this->firstSent()?->controls()->toArray(),
        );
    }

    public function test_a_mid_stream_failure_is_answered_after_the_entries_already_written(): void
    {
        $entry = new LdapMessageResponse(1, new SearchResultEntry(Entry::create('cn=a,dc=bar')));

        $this->subject->process(
            $this->contextFor((new SearchRequest(Filters::present('cn')))->base('dc=bar')),
            new StreamMiddlewareHandler(ResponseStream::streaming(
                (function () use ($entry): Generator {
                    yield $entry;

                    throw new OperationException('Backend failed.', ResultCode::OPERATIONS_ERROR);
                })(),
                static fn(): SearchOperationResult => throw new OperationException('unreached'),
            )),
        );

        // The already-produced entry went out, then the failure rendered as the search's terminal.
        self::assertSame(
            $entry,
            $this->sent[0] ?? null,
        );
        $done = $this->sent[1]->getResponse() ?? null;
        self::assertInstanceOf(SearchResultDone::class, $done);
        self::assertSame(
            ResultCode::OPERATIONS_ERROR,
            $done->getResultCode(),
        );
    }

    public function test_memory_exhaustion_mid_stream_is_answered_as_busy_after_the_entries_already_written(): void
    {
        $entry = new LdapMessageResponse(
            1,
            new SearchResultEntry(Entry::create('cn=a,dc=bar')),
        );

        $this->subject->process(
            $this->contextFor((new SearchRequest(Filters::present('cn')))->base('dc=bar')),
            new StreamMiddlewareHandler(ResponseStream::streaming(
                (static function () use ($entry): Generator {
                    yield $entry;

                    throw new StorageResourceExhaustedException(new \PDOException('out of memory'));
                })(),
                static fn(): SearchOperationResult => throw new OperationException('unreached'),
            )),
        );

        self::assertSame(
            $entry,
            $this->sent[0] ?? null,
        );
        $done = $this->sent[1]->getResponse() ?? null;
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::BUSY,
            $done->getResultCode(),
        );
    }

    public function test_a_storage_outage_mid_stream_is_logged_with_what_failed(): void
    {
        $outcome = $this->subject->process(
            $this->contextFor((new SearchRequest(Filters::present('cn')))->base('dc=bar')),
            new StreamMiddlewareHandler(ResponseStream::streaming(
                (static function (): Generator {
                    yield new LdapMessageResponse(
                        1,
                        new SearchResultEntry(Entry::create('cn=a,dc=bar')),
                    );

                    throw new StorageIoException('The connection to the database was lost.');
                })(),
                static fn(): SearchOperationResult => throw new OperationException('unreached'),
            )),
        )->outcome();
        self::assertInstanceOf(
            AuditableResult::class,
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

    public function test_it_keeps_a_matched_dn_the_token_may_see(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn(Entry::create('dc=bar'));
        $this->mockAccessControl
            ->method('isEntryVisible')
            ->willReturn(true);

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('dc=bar'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            'dc=bar',
            $response->getDn()->toString(),
        );
    }

    public function test_it_drops_a_matched_dn_the_access_control_hides(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn(Entry::create('dc=bar'));
        $this->mockAccessControl
            ->method('isEntryVisible')
            ->willReturn(false);

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('dc=bar'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            '',
            $response->getDn()->toString(),
        );
    }

    public function test_it_drops_a_matched_dn_when_the_backend_has_no_ancestor(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn(null);

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('dc=bar'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            '',
            $response->getDn()->toString(),
        );
    }

    public function test_a_matched_dn_is_spelled_as_the_request_named_it(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,OU=People,DC=Bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('ou=people,dc=bar'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            'OU=People,DC=Bar',
            $response->getDn()->toString(),
        );
    }

    public function test_a_matched_dn_above_a_new_superior_is_spelled_as_the_request_named_it(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new ModifyDnRequest(
                'cn=moving,dc=bar',
                'cn=moving',
                true,
                'OU=Missing,OU=Moved,DC=Bar',
            )),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('ou=moved,dc=bar'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(ModifyDnResponse::class, $response);
        self::assertSame(
            'OU=Moved,DC=Bar',
            $response->getDn()->toString(),
        );
    }

    public function test_a_matched_dn_preserves_client_whitespace_on_exact_depth(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new DeleteRequest('OU=People, DC=Bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('ou=people,dc=bar'))),
        );

        $deleteResponse = $this->firstSent()?->getResponse();
        self::assertInstanceOf(
            DeleteResponse::class,
            $deleteResponse,
        );
        self::assertSame(
            'OU=People, DC=Bar',
            $deleteResponse->getDn()->toString(),
        );
    }

    public function test_a_matched_dn_handles_a_shorter_first_dn_on_modify_dn(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new ModifyDnRequest(
                'dc=bar',
                'dc=bar',
                true,
                str_repeat(
                    'a=1,',
                    200,
                ) . 'OU=Moved,DC=Bar',
            )),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('ou=moved,dc=bar'))),
        );

        $moveResponse = $this->firstSent()?->getResponse();
        self::assertInstanceOf(
            ModifyDnResponse::class,
            $moveResponse,
        );
        self::assertSame(
            'OU=Moved,DC=Bar',
            $moveResponse->getDn()->toString(),
        );
    }

    public function test_a_matched_dn_the_request_did_not_name_is_kept_as_given(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('dc=elsewhere'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            'dc=elsewhere',
            $response->getDn()->toString(),
        );
    }

    public function test_an_empty_matched_dn_is_returned_without_throwing(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn(''))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(
            DeleteResponse::class,
            $response,
        );
        self::assertSame(
            '',
            $response->getDn()->toString(),
        );
    }

    public function test_a_malformed_matched_dn_is_kept_as_given_without_throwing(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('not-a-dn'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(
            DeleteResponse::class,
            $response,
        );
        self::assertSame(
            'not-a-dn',
            $response->getDn()->toString(),
        );
    }

    public function test_a_malformed_first_provided_dn_still_matches_the_new_superior(): void
    {
        $this->givenTheMatchedEntryIsVisible();

        $this->subject->process(
            $this->contextFor(new ModifyDnRequest(
                'not-a-dn',
                'cn=x',
                true,
                'OU=Missing,OU=Moved,DC=Bar',
            )),
            new ThrowingMiddlewareHandler($this->noSuchObject(new Dn('ou=moved,dc=bar'))),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(
            ModifyDnResponse::class,
            $response,
        );
        self::assertSame(
            'OU=Moved,DC=Bar',
            $response->getDn()->toString(),
        );
    }

    public function test_it_answers_a_storage_failure_without_naming_the_internals(): void
    {
        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler(new StorageIoException('Failed to prepare SQL statement.')),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            ResultCode::UNAVAILABLE,
            $response->getResultCode(),
        );
        self::assertSame(
            'The backend storage is currently unavailable.',
            $response->getDiagnosticMessage(),
        );
    }

    public function test_it_answers_a_taken_dn_with_entry_already_exists(): void
    {
        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler(
                new EntryAlreadyExistsException('Entry already exists: cn=taken,dc=bar'),
            ),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            ResultCode::ENTRY_ALREADY_EXISTS,
            $response->getResultCode(),
        );
        self::assertSame(
            'Entry already exists: cn=taken,dc=bar',
            $response->getDiagnosticMessage(),
        );
    }

    public function test_it_answers_an_unmapped_failure_generically(): void
    {
        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler(new RuntimeException('a bug naming internals')),
        );

        $response = $this->firstSent()?->getResponse();
        self::assertInstanceOf(DeleteResponse::class, $response);
        self::assertSame(
            ResultCode::OTHER,
            $response->getResultCode(),
        );
        self::assertSame(
            'The result could not be completed.',
            $response->getDiagnosticMessage(),
        );
    }

    public function test_it_leaves_a_session_ending_failure_to_the_connection(): void
    {
        $this->expectException(ProtocolException::class);

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler(new ProtocolException('The response could not be encoded.')),
        );
    }

    public function test_a_failed_socket_ends_the_session_without_writing_an_answer_to_it(): void
    {
        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessages');

        $this->expectException(WriteTimeoutException::class);

        $this->subject->process(
            $this->contextFor(new DeleteRequest('cn=missing,dc=bar')),
            new ThrowingMiddlewareHandler(new WriteTimeoutException('The write operation timed out after 30 seconds.')),
        );
    }

    private function givenTheMatchedEntryIsVisible(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn(Entry::create('dc=bar'));
        $this->mockAccessControl
            ->method('isEntryVisible')
            ->willReturn(true);
    }

    private function noSuchObject(Dn $matchedDn): OperationException
    {
        return new OperationException(
            'No such object.',
            ResultCode::NO_SUCH_OBJECT,
            null,
            $matchedDn,
        );
    }

    private function firstSent(): ?LdapMessageResponse
    {
        return $this->sent[0] ?? null;
    }

    private function contextFor(RequestInterface $request): ServerRequestContext
    {
        return new ServerRequestContext(
            new LdapMessageRequest(1, $request),
            $this->mockToken,
        );
    }
}
