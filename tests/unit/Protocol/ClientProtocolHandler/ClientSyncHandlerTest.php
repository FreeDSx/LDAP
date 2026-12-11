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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ClientProtocolHandler;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\LdapUrl;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\SyncRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SearchResultReference;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Protocol\ClientProtocolHandler\ClientSyncHandler;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Result\SyncReferralResult;
use FreeDSx\Ldap\Sync\Session;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Unit\FreeDSx\Ldap\TestFactoryTrait;

final class ClientSyncHandlerTest extends TestCase
{
    use TestFactoryTrait;

    private ClientSyncHandler $subject;

    private ClientQueue&MockObject $mockQueue;

    private ClientOptions $options;

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ClientQueue::class);
        $this->options = new ClientOptions();

        $this->subject = new ClientSyncHandler(
            $this->mockQueue,
            $this->options,
        );
    }

    public function test_it_should_set_a_default_DN_for_a_request_that_has_none(): void
    {
        $this->options->setBaseDn('cn=foo');

        $nockResponse = $this->createMock(LdapMessageResponse::class);
        $mockMessage = $this->createMock(LdapMessageRequest::class);
        $mockSyncRequest = $this->createMock(SyncRequest::class);

        $this->mockQueue
            ->expects($this->once())
            ->method('getMessage')
            ->willReturn($nockResponse);

        $this->mockQueue
            ->expects($this->once())
            ->method('sendMessage');

        $mockMessage
            ->method('getRequest')
            ->willReturn($mockSyncRequest);
        $mockSyncRequest
            ->method('getBaseDn')
            ->willReturn(null);

        $mockSyncRequest
            ->expects($this->once())
            ->method('setBaseDn')
            ->with('cn=foo');

        $this->subject->handleRequest($mockMessage);
    }

    public function test_it_should_retrieve_results_until_it_receives_a_search_done_with_a_sync_done_control(): void
    {
        $messageTo = new LdapMessageRequest(
            1,
            new SyncRequest(),
            new SyncRequestControl(),
        );
        $response = new LdapMessageResponse(
            1,
            new SearchResultEntry(new Entry('bar')),
        );

        $entries = [
            new SearchResultEntry(new Entry('foo')),
            new SearchResultEntry(new Entry('foo')),
            new SearchResultEntry(new Entry('foo')),
        ];
        $referrals = [
            new SearchResultReference(new LdapUrl('ldap://foo')),
        ];

        $this->mockQueue
            ->expects($this->exactly(5))
            ->method('getMessage')
            ->with(1)
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(1, $entries[0]),
                new LdapMessageResponse(1, $entries[1]),
                new LdapMessageResponse(1, $referrals[0]),
                new LdapMessageResponse(1, $entries[2]),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(
                        0,
                        'cn=foo',
                        'bar',
                    ),
                    new SyncDoneControl('foo'),
                ),
            );

        self::assertEquals(
            self::makeSearchResponseFromEntries(
                dn: 'cn=foo',
                diagnostic: 'bar',
                controls: [
                    new SyncDoneControl('foo'),
                ],
            ),
            $this->subject->handleResponse(
                $messageTo,
                $response,
            ),
        );
    }

    public function test_it_should_throw_an_exception_if_a_sync_request_control_was_not_provided(): void
    {
        self::expectExceptionObject(new RuntimeException(sprintf(
            'Expected a "%s", but there is none.',
            SyncRequestControl::class,
        )));

        $this->subject->handleResponse(
            new LdapMessageRequest(
                1,
                new SyncRequest(),
            ),
            new LdapMessageResponse(
                1,
                new SearchResultEntry(new Entry('bar')),
            ),
        );
    }

    public function test_it_should_process_a_sync_entry(): void
    {
        $entry = new Entry('bar');
        $syncState = new SyncStateControl(
            SyncStateControl::STATE_ADD,
            'foo',
            'bar',
        );

        $entyProcessed = null;
        $handler = function (SyncEntryResult $result) use (&$entyProcessed) {
            $entyProcessed = $result->getEntry();
        };

        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useEntryHandler($handler(...)),
            new SyncRequestControl(),
        );
        $response = new LdapMessageResponse(
            1,
            new SearchResultEntry($entry),
            $syncState,
        );

        $this->mockQueue
            ->expects($this->once())
            ->method('getMessage')
            ->with(1)
            ->willReturn(
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(
                        0,
                        'cn=foo',
                        'bar',
                    ),
                    new SyncDoneControl('foo'),
                ),
            );

        self::assertEquals(
            $this::makeSearchResponseFromEntries(
                dn: 'cn=foo',
                diagnostic: 'bar',
                controls: [
                    new SyncDoneControl('foo'),
                ],
            ),
            $this->subject->handleResponse(
                $messageTo,
                $response,
            ),
        );
        self::assertSame(
            $entry,
            $entyProcessed,
        );
    }

    public function test_it_should_process_a_sync_id_set(): void
    {
        $setProcessed = null;
        $handler = function (SyncIdSetResult $result) use (&$setProcessed) {
            $setProcessed = $result->getEntryUuids();
        };
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useIdSetHandler($handler(...)),
            new SyncRequestControl(),
        );
        $response = new LdapMessageResponse(
            1,
            new SyncIdSet(['bar']),
        );

        $this->mockQueue
            ->expects($this->once())
            ->method('getMessage')
            ->with(1)
            ->willReturn(
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(
                        0,
                        'cn=foo',
                        'bar',
                    ),
                    new SyncDoneControl('foo'),
                ),
            );

        self::assertEquals(
            self::makeSearchResponseFromEntries(
                dn: 'cn=foo',
                diagnostic: 'bar',
                controls: [
                    new SyncDoneControl('foo'),
                ],
            ),
            $this->subject->handleResponse(
                $messageTo,
                $response,
            ),
        );
        self::assertSame(
            ['bar'],
            $setProcessed,
        );
    }

    public function test_an_id_set_cookie_is_saved_after_the_id_set_handler_runs(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useIdSetHandler(function () use (&$events): void {
                    $events[] = 'id-set';
                })
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                $this->deletedIdSet(),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            $this->refreshDone(),
        );

        self::assertSame(
            [
                'id-set',
                'cookie:after-deletes',
            ],
            $events,
        );
    }

    public function test_an_id_set_handler_that_throws_leaves_the_set_cookie_unsaved(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useIdSetHandler(function (): void {
                    throw new RuntimeException('The deletes could not be applied.');
                })
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturn($this->deletedIdSet());

        $this->expectException(RuntimeException::class);

        try {
            $this->subject->handleResponse(
                $messageTo,
                $this->refreshDone(),
            );
        } finally {
            self::assertSame(
                [],
                $cookies,
            );
        }
    }

    public function test_an_entry_state_cookie_is_saved_after_the_entry_handler_runs(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                })
                ->useEntryHandler(function () use (&$events): void {
                    $events[] = 'entry';
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                $this->persistedEntry('after-foo'),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            $this->refreshDone(),
        );

        self::assertSame(
            [
                'entry',
                'cookie:after-foo',
            ],
            $events,
        );
    }

    public function test_an_entry_handler_that_throws_leaves_the_state_cookie_unsaved(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                })
                ->useEntryHandler(function (): void {
                    throw new RuntimeException('The entry could not be applied.');
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturn($this->persistedEntry('after-foo'));

        $this->expectException(RuntimeException::class);

        try {
            $this->subject->handleResponse(
                $messageTo,
                $this->refreshDone(),
            );
        } finally {
            self::assertSame(
                [],
                $cookies,
            );
        }
    }

    public function test_a_referral_state_cookie_is_saved_after_the_referral_handler_runs(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                })
                ->useReferralHandler(function () use (&$events): void {
                    $events[] = 'referral';
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultReference(new LdapUrl('ldap://foo')),
                    new SyncStateControl(
                        SyncStateControl::STATE_ADD,
                        'foo',
                        'after-referral',
                    ),
                ),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            $this->refreshDone(),
        );

        self::assertSame(
            [
                'referral',
                'cookie:after-referral',
            ],
            $events,
        );
    }

    public function test_an_empty_cookie_does_not_replace_the_saved_cookie(): void
    {
        $cookies = [];
        $requestControl = new SyncRequestControl(
            SyncRequestControl::MODE_REFRESH_ONLY,
            'saved',
        );
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                }),
            $requestControl,
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturn($this->syncDone(''));

        $this->subject->handleResponse(
            $messageTo,
            $this->persistedEntry(''),
        );

        self::assertSame(
            [],
            $cookies,
        );
        self::assertSame(
            'saved',
            $requestControl->getCookie(),
        );
    }

    public function test_an_empty_refresh_required_cookie_reissues_the_sync_without_a_cookie(): void
    {
        $refreshCookies = [];
        $requestControl = new SyncRequestControl(
            SyncRequestControl::MODE_REFRESH_ONLY,
            'stale',
        );
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshRequiredHandler(function (?string $cookie) use (&$refreshCookies): void {
                    $refreshCookies[] = $cookie;
                }),
            $requestControl,
        );
        $sentCookies = [];

        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function () use (&$sentCookies, $requestControl): ClientQueue {
                $sentCookies[] = $requestControl->getCookie();

                return $this->mockQueue;
            });
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED),
                    new SyncDoneControl(''),
                ),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            $this->persistedEntry(null),
        );

        self::assertSame(
            [null],
            $refreshCookies,
        );
        self::assertSame(
            [null],
            $sentCookies,
        );
    }

    public function test_a_present_phase_followed_by_a_delete_phase_is_reported_as_having_a_present_phase(): void
    {
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function (Session $session) use (&$capturedSession): void {
                    $capturedSession = $session;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SyncRefreshDelete(refreshDone: true),
                ),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SyncRefreshPresent(refreshDone: false),
            ),
        );

        self::assertTrue($capturedSession?->hasRefreshDeletes());
        self::assertTrue($capturedSession->hasPresentPhase());
    }

    public function test_a_refresh_cookie_is_saved_after_the_refresh_done_handler_runs(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function () use (&$events): void {
                    $events[] = 'refresh-done';
                })
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SyncRefreshDelete(
                        true,
                        'refreshed',
                    ),
                ),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SyncRefreshPresent(
                    false,
                    'delimiter',
                ),
            ),
        );

        self::assertSame(
            [
                'refresh-done',
                'cookie:refreshed',
            ],
            $events,
        );
    }

    #[DataProvider('refreshCookieProvider')]
    public function test_the_refresh_done_handler_learns_whether_a_new_cookie_is_saved_after_it(
        string $refreshCookie,
        bool $saved,
    ): void {
        $seen = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function (Session $session) use (&$seen): void {
                    $seen[] = $session->hasRefreshCookie();
                }),
            new SyncRequestControl(
                SyncRequestControl::MODE_REFRESH_AND_PERSIST,
                'current',
            ),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SyncRefreshDelete(
                        true,
                        $refreshCookie,
                    ),
                ),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SyncRefreshPresent(
                    false,
                    'current',
                ),
            ),
        );

        self::assertSame(
            [$saved],
            $seen,
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function refreshCookieProvider(): iterable
    {
        yield 'a new cookie' => [
            'refreshed',
            true,
        ];
        yield 'the cookie the session holds' => [
            'current',
            false,
        ];
    }

    public function test_a_refresh_done_handler_that_throws_leaves_the_refresh_cookie_unsaved(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function (): void {
                    throw new RuntimeException('The refresh could not be reconciled.');
                })
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );

        $this->expectException(RuntimeException::class);

        try {
            $this->subject->handleResponse(
                $messageTo,
                new LdapMessageResponse(
                    1,
                    new SyncRefreshPresent(
                        true,
                        'refreshed',
                    ),
                ),
            );
        } finally {
            self::assertSame(
                [],
                $cookies,
            );
        }
    }

    public function test_a_listen_that_ends_before_its_refresh_completes_saves_no_cookie(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturn($this->syncDone('ended'));

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SyncNewCookie('mid-refresh'),
            ),
        );

        self::assertSame(
            [],
            $cookies,
        );
    }

    public function test_a_poll_completes_its_refresh_at_the_sync_done(): void
    {
        $events = [];
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function (Session $session) use (&$events, &$capturedSession): void {
                    $capturedSession = $session;
                    $events[] = 'refresh-done';
                })
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                }),
            new SyncRequestControl(),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageResponse(
                1,
                new SearchResultDone(ResultCode::SUCCESS),
                new SyncDoneControl(
                    'polled',
                    true,
                ),
            ));

        $this->subject->handleResponse(
            $messageTo,
            $this->persistedEntry(null),
        );

        self::assertSame(
            [
                'refresh-done',
                'cookie:polled',
            ],
            $events,
        );
        self::assertTrue($capturedSession?->hasRefreshDeletes());
    }

    public function test_a_canceled_sync_saves_no_cookie_from_its_sync_done(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                })
                ->useEntryHandler(function (): void {
                    throw new CancelRequestException();
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                $this->persistedEntry('after-entry'),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(ResultCode::CANCELED),
                    new SyncDoneControl('after-cancel'),
                ),
                new LdapMessageResponse(
                    2,
                    new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SyncRefreshPresent(
                    true,
                    'refreshed',
                ),
            ),
        );

        self::assertSame(
            ['refreshed'],
            $cookies,
        );
    }

    public function test_no_cookie_is_saved_after_a_cancel_that_lets_messages_continue(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                })
                ->useEntryHandler(function (): void {
                    throw new CancelRequestException();
                })
                ->useCancelStrategy(SearchRequest::CANCEL_CONTINUE),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                $this->persistedEntry(null),
                new LdapMessageResponse(
                    1,
                    new SyncNewCookie('covers-the-entry'),
                ),
                $this->canceledDone(),
                $this->cancelResponse(),
            );

        $this->subject->handleResponse(
            $messageTo,
            $this->refreshDone(),
        );

        self::assertSame(
            [],
            $cookies,
        );
    }

    public function test_a_refresh_that_completes_after_a_cancel_fires_no_refresh_done_handler(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function () use (&$events): void {
                    $events[] = 'refresh-done';
                })
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                })
                ->useEntryHandler(function (): void {
                    throw new CancelRequestException();
                })
                ->useCancelStrategy(SearchRequest::CANCEL_CONTINUE),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SyncRefreshPresent(
                        true,
                        'refreshed',
                    ),
                ),
                $this->canceledDone(),
                $this->cancelResponse(),
            );

        $this->subject->handleResponse(
            $messageTo,
            $this->persistedEntry(null),
        );

        self::assertSame(
            [],
            $events,
        );
    }

    public function test_a_refresh_required_cookie_is_held_until_the_reissued_refresh_completes(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshRequiredHandler(function (?string $cookie) use (&$events): void {
                    $events[] = 'refresh-required:' . $cookie;
                })
                ->useCookieHandler(function (string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );
        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnSelf();
        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                $this->persistedEntry(null),
                $this->syncDone(),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SearchResultDone(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED),
                new SyncDoneControl('retry'),
            ),
        );

        self::assertSame(
            ['refresh-required:retry'],
            $events,
        );
    }

    public function test_a_cancel_from_a_polls_refresh_done_handler_ends_the_poll_without_its_cookie(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function (): void {
                    throw new CancelRequestException();
                })
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                }),
            new SyncRequestControl(),
        );
        $this->mockQueue
            ->method('getMessage')
            ->willReturn($this->syncDone('polled'));

        $this->subject->handleResponse(
            $messageTo,
            $this->persistedEntry(null),
        );

        self::assertSame(
            [],
            $cookies,
        );
    }

    public function test_a_sync_that_fails_with_a_sync_done_raises_an_operation_exception_and_saves_no_cookie(): void
    {
        $cookies = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (string $cookie) use (&$cookies): void {
                    $cookies[] = $cookie;
                }),
            new SyncRequestControl(),
        );

        $this->expectException(OperationException::class);

        try {
            $this->subject->handleResponse(
                $messageTo,
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(ResultCode::BUSY),
                    new SyncDoneControl('busy'),
                ),
            );
        } finally {
            self::assertSame(
                [],
                $cookies,
            );
        }
    }

    public function test_a_sync_restores_the_handlers_its_request_had(): void
    {
        $syncRequest = new SyncRequest();
        $this->mockQueue
            ->method('getMessage')
            ->willReturn($this->syncDone());

        $this->subject->handleResponse(
            new LdapMessageRequest(
                1,
                $syncRequest,
                new SyncRequestControl(),
            ),
            $this->persistedEntry(null),
        );

        self::assertNull($syncRequest->getEntryHandler());
        self::assertNull($syncRequest->getReferralHandler());
        self::assertNull($syncRequest->getIntermediateResponseHandler());
    }

    public function test_a_refresh_delete_in_progress_sets_phase_delete_and_refresh_is_not_complete(): void
    {
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useEntryHandler(function (SyncEntryResult $_result, Session $session) use (&$capturedSession): void {
                    $capturedSession = $session;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );

        $this->mockQueue
            ->expects($this->exactly(2))
            ->method('getMessage')
            ->with(1)
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultEntry(new Entry('bar')),
                    new SyncStateControl(SyncStateControl::STATE_ADD, 'foo'),
                ),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(0, '', ''),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(1, new SyncRefreshDelete(refreshDone: false)),
        );

        self::assertSame(
            Session::PHASE_DELETE,
            $capturedSession?->getPhase(),
        );
        self::assertFalse($capturedSession->isRefreshComplete());
    }

    public function test_a_refresh_delete_done_sets_null_phase_and_marks_refresh_complete(): void
    {
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useEntryHandler(function (SyncEntryResult $_result, Session $session) use (&$capturedSession): void {
                    $capturedSession = $session;
                }),
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->expects($this->exactly(2))
            ->method('getMessage')
            ->with(1)
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultEntry(new Entry('bar')),
                    new SyncStateControl(SyncStateControl::STATE_ADD, 'foo'),
                ),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(0, '', ''),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(1, new SyncRefreshDelete(refreshDone: true)),
        );

        self::assertNull($capturedSession?->getPhase());
        self::assertTrue($capturedSession?->isRefreshComplete());
    }

    public function test_the_refresh_done_handler_fires_when_the_refresh_completes(): void
    {
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshDoneHandler(function (Session $session) use (&$capturedSession): void {
                    $capturedSession = $session;
                }),
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->expects($this->exactly(2))
            ->method('getMessage')
            ->with(1)
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultEntry(new Entry('bar')),
                    new SyncStateControl(SyncStateControl::STATE_ADD, 'foo'),
                ),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(0, '', ''),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(1, new SyncRefreshDelete(refreshDone: true)),
        );

        self::assertTrue($capturedSession?->isRefreshComplete());
        self::assertTrue($capturedSession->hasRefreshDeletes());
    }

    public function test_the_refresh_required_handler_fires_before_the_reissued_sync_is_processed(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useRefreshRequiredHandler(function (?string $cookie) use (&$events): void {
                    $events[] = 'refresh-required:' . var_export($cookie, true);
                })
                ->useEntryHandler(function (SyncEntryResult $result) use (&$events): void {
                    $events[] = 'entry:' . $result->getEntry()->getDn()->toString();
                }),
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->expects($this->once())
            ->method('sendMessage')
            ->willReturnSelf();
        $this->mockQueue
            ->expects($this->exactly(3))
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED),
                    new SyncDoneControl(
                        null,
                        true,
                    ),
                ),
                new LdapMessageResponse(
                    2,
                    new SearchResultEntry(new Entry('cn=bar')),
                    new SyncStateControl(
                        SyncStateControl::STATE_ADD,
                        'bar',
                    ),
                ),
                new LdapMessageResponse(
                    2,
                    new SearchResultDone(0),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SearchResultEntry(new Entry('cn=foo')),
                new SyncStateControl(
                    SyncStateControl::STATE_ADD,
                    'foo',
                ),
            ),
        );

        self::assertSame(
            [
                'entry:cn=foo',
                'refresh-required:NULL',
                'entry:cn=bar',
            ],
            $events,
        );
    }

    public function test_the_refresh_required_handler_receives_the_retry_cookie_before_the_cookie_handler(): void
    {
        $events = [];
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useCookieHandler(function (?string $cookie) use (&$events): void {
                    $events[] = 'cookie:' . $cookie;
                })
                ->useRefreshRequiredHandler(function (?string $cookie) use (&$events): void {
                    $events[] = 'refresh-required:' . $cookie;
                }),
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnSelf();
        $this->mockQueue
            ->expects($this->exactly(2))
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED),
                    new SyncDoneControl('retry'),
                ),
                new LdapMessageResponse(
                    2,
                    new SearchResultDone(0),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SearchResultEntry(new Entry('cn=foo')),
                new SyncStateControl(
                    SyncStateControl::STATE_ADD,
                    'foo',
                ),
            ),
        );

        self::assertSame(
            [
                'refresh-required:retry',
                'cookie:retry',
            ],
            $events,
        );
    }

    public function test_a_refresh_present_in_progress_sets_phase_present_and_refresh_is_not_complete(): void
    {
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useEntryHandler(function (SyncEntryResult $_result, Session $session) use (&$capturedSession): void {
                    $capturedSession = $session;
                }),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );

        $this->mockQueue
            ->expects($this->exactly(2))
            ->method('getMessage')
            ->with(1)
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultEntry(new Entry('bar')),
                    new SyncStateControl(SyncStateControl::STATE_ADD, 'foo'),
                ),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(0, '', ''),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(1, new SyncRefreshPresent(refreshDone: false)),
        );

        self::assertSame(
            Session::PHASE_PRESENT,
            $capturedSession?->getPhase(),
        );
        self::assertFalse($capturedSession->isRefreshComplete());
    }

    public function test_a_refresh_present_done_sets_null_phase_and_marks_refresh_complete(): void
    {
        $capturedSession = null;
        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useEntryHandler(function (SyncEntryResult $_result, Session $session) use (&$capturedSession): void {
                    $capturedSession = $session;
                }),
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->expects($this->exactly(2))
            ->method('getMessage')
            ->with(1)
            ->willReturnOnConsecutiveCalls(
                new LdapMessageResponse(
                    1,
                    new SearchResultEntry(new Entry('bar')),
                    new SyncStateControl(SyncStateControl::STATE_ADD, 'foo'),
                ),
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(0, '', ''),
                    new SyncDoneControl(),
                ),
            );

        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(1, new SyncRefreshPresent(refreshDone: true)),
        );

        self::assertNull($capturedSession?->getPhase());
        self::assertTrue($capturedSession?->isRefreshComplete());
        self::assertFalse($capturedSession->hasRefreshDeletes());
    }

    public function test_it_should_process_a_sync_referral(): void
    {
        $referral = new LdapUrl('bar');
        $syncState = new SyncStateControl(
            SyncStateControl::STATE_ADD,
            'foo',
            'bar',
        );

        $referralsProcessed = null;
        $handler = function (SyncReferralResult $result) use (&$referralsProcessed) {
            $referralsProcessed = $result->getReferrals();
        };

        $messageTo = new LdapMessageRequest(
            1,
            (new SyncRequest())
                ->useReferralHandler($handler(...)),
            new SyncRequestControl(),
        );
        $response = new LdapMessageResponse(
            1,
            new SearchResultReference($referral),
            $syncState,
        );

        $this->mockQueue
            ->expects($this->once())
            ->method('getMessage')
            ->with(1)
            ->willReturn(
                new LdapMessageResponse(
                    1,
                    new SearchResultDone(
                        0,
                        'cn=foo',
                        'bar',
                    ),
                    new SyncDoneControl('foo'),
                ),
            );

        self::assertEquals(
            self::makeSearchResponseFromEntries(
                dn: 'cn=foo',
                diagnostic: 'bar',
                controls: [
                    new SyncDoneControl('foo'),
                ],
            ),
            $this->subject->handleResponse(
                $messageTo,
                $response,
            ),
        );
        self::assertSame(
            [$referral],
            $referralsProcessed,
        );
    }

    public function test_a_refused_sync_surfaces_as_an_operation_exception(): void
    {
        $messageTo = new LdapMessageRequest(
            1,
            new SyncRequest(),
            new SyncRequestControl(),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        // A refusal carries no SyncDoneControl, so the loop reads it as complete and must not return it as a result.
        $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SearchResultDone(
                    ResultCode::UNWILLING_TO_PERFORM,
                    '',
                    'Content synchronization is not supported.',
                ),
            ),
        );
    }

    /**
     * OpenLDAP ITS#6138 (https://www.openldap.com/lists/openldap-bugs/200906/msg00012.html):
     * A race between Cancel and Syncprov can tear down the connection as a side effect of
     * cancel.c setting o_abandon before o_cancel. When a cancel was already dispatched, treat
     * a subsequent ConnectionException as a successful cancellation rather than a failure.
     */
    public function test_a_connection_exception_after_cancel_is_treated_as_successful_cancellation(): void
    {
        $syncRequest = new SyncRequest();
        $syncRequest->useEntryHandler(function (): void {
            throw new CancelRequestException();
        });

        $messageTo = new LdapMessageRequest(
            1,
            $syncRequest,
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);

        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new ConnectionException('The connection to the server has been lost.'));

        $result = $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SearchResultEntry(new Entry('foo')),
                new SyncStateControl(SyncStateControl::STATE_ADD, 'uuid'),
            ),
        );

        self::assertInstanceOf(LdapMessageResponse::class, $result);
        self::assertInstanceOf(SearchResultDone::class, $result->getResponse());
        self::assertSame(
            ResultCode::CANCELED,
            $result->getResponse()->getResultCode(),
        );
    }

    public function test_the_sync_done_cookie_is_captured_when_a_cancel_is_requested(): void
    {
        $syncRequest = new SyncRequest();
        $syncRequest->useEntryHandler(function (): void {
            throw new CancelRequestException();
        });

        $messageTo = new LdapMessageRequest(
            1,
            $syncRequest,
            new SyncRequestControl(),
        );

        $this->mockQueue
            ->method('generateId')
            ->willReturn(2);

        $drainCallCount = 0;
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(
                function () use (&$drainCallCount): LdapMessageResponse {
                    $cancelResponse = new LdapMessageResponse(
                        2,
                        new ExtendedResponse(new LdapResult(ResultCode::CANCELED)),
                    );
                    $searchDone = new LdapMessageResponse(
                        1,
                        new SearchResultDone(ResultCode::CANCELED, '', ''),
                        new SyncDoneControl('final-cookie'),
                    );
                    $drainCallCount++;

                    return $drainCallCount === 1 ? $searchDone : $cancelResponse;
                },
            );

        $result = $this->subject->handleResponse(
            $messageTo,
            new LdapMessageResponse(
                1,
                new SearchResultEntry(new Entry('foo')),
                new SyncStateControl(SyncStateControl::STATE_ADD, 'uuid'),
            ),
        );

        self::assertSame(
            'final-cookie',
            $result?->controls()->getByClass(SyncDoneControl::class)?->getCookie(),
        );
    }

    private function syncDone(?string $cookie = null): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SearchResultDone(0),
            new SyncDoneControl($cookie),
        );
    }

    private function canceledDone(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SearchResultDone(ResultCode::CANCELED),
            new SyncDoneControl('after-cancel'),
        );
    }

    private function cancelResponse(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            2,
            new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
        );
    }

    private function refreshDone(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SyncRefreshDelete(true),
        );
    }

    private function deletedIdSet(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SyncIdSet(
                ['bar'],
                true,
                'after-deletes',
            ),
        );
    }

    private function persistedEntry(?string $cookie): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SearchResultEntry(new Entry('cn=foo')),
            new SyncStateControl(
                SyncStateControl::STATE_MODIFY,
                'foo',
                $cookie,
            ),
        );
    }
}
