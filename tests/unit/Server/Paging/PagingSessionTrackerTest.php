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

namespace Tests\Unit\FreeDSx\Ldap\Server\Paging;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Queue\Budget\BudgetShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Paging\PagingRequest;
use FreeDSx\Ldap\Server\Paging\PagingRequestFingerprint;
use FreeDSx\Ldap\Server\Paging\PagingSession;
use FreeDSx\Ldap\Server\Paging\PagingSessions;
use FreeDSx\Ldap\Server\Paging\PagingSessionTracker;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class PagingSessionTrackerTest extends TestCase
{
    private const MAX_SESSIONS = 2;

    private const BUDGET = 400_000;

    private PagingSessions $sessions;

    private RecordingLogger $logger;

    private RequestBudget $budget;

    private PagingSessionTracker $subject;

    protected function setUp(): void
    {
        $this->sessions = new PagingSessions();
        $this->logger = new RecordingLogger();
        $this->budget = new RequestBudget();
        $share = new IdentityShare(
            new ServerAuthorization(TestServerOptions::defaults()),
            self::BUDGET,
        );
        $this->subject = new PagingSessionTracker(
            $this->sessions,
            new HeldResponses(
                $this->budget,
                self::BUDGET,
                $share,
                new HeldRequests(
                    $this->budget,
                    self::BUDGET,
                    $share,
                ),
            ),
            self::MAX_SESSIONS,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_a_search_that_is_just_starting_resumes_no_session(): void
    {
        self::assertNull($this->subject->find(self::pagingRequest()));
    }

    public function test_a_continuation_resumes_the_session_its_cookie_names(): void
    {
        $session = self::sessionFor(
            self::pagingRequest(),
            'cookie',
        );
        $this->sessions->add($session);

        self::assertSame(
            $session,
            $this->subject->find(self::pagingRequest('cookie')),
        );
    }

    public function test_a_continuation_naming_no_session_is_unwilling_to_perform(): void
    {
        try {
            $this->subject->find(self::pagingRequest('unknown'));
            self::fail('The continuation should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    public function test_a_continuation_of_the_same_search_is_accepted(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertSameSearch(
            self::pagingRequest('cookie'),
            self::sessionFor(
                self::pagingRequest(),
                'cookie',
            ),
        );
    }

    public function test_a_continuation_of_another_search_is_an_operations_error(): void
    {
        try {
            $this->subject->assertSameSearch(
                self::pagingRequest(
                    'cookie',
                    '(cn=other)',
                ),
                self::sessionFor(
                    self::pagingRequest(),
                    'cookie',
                ),
            );
            self::fail('The continuation should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::OPERATIONS_ERROR,
                $e->getCode(),
            );
        }
    }

    public function test_a_first_page_starts_a_session_under_the_cookie_it_returns(): void
    {
        $cookie = $this->subject->keep(
            self::pagingRequest(),
            null,
            PageCursor::afterEntry(10),
        );

        self::assertSame(
            [true, 1],
            [$this->sessions->has($cookie), $this->sessions->count()],
        );
    }

    public function test_a_later_page_advances_its_session_under_a_new_cookie(): void
    {
        $session = self::sessionFor(
            self::pagingRequest(),
            'cookie',
        );
        $this->sessions->add($session);

        $cookie = $this->subject->keep(
            self::pagingRequest('cookie'),
            $session,
            PageCursor::afterEntry(20),
        );

        self::assertSame(
            [$cookie, 1],
            [$session->nextCookie(), $this->sessions->count()],
        );
        self::assertNotSame(
            'cookie',
            $cookie,
        );
    }

    public function test_a_new_session_at_the_limit_evicts_the_oldest_and_records_it(): void
    {
        $oldest = self::sessionFor(
            self::pagingRequest(),
            'oldest',
        );
        $this->sessions->add($oldest);
        $this->sessions->add(self::sessionFor(
            self::pagingRequest(),
            'newer',
        ));

        $this->subject->keep(
            self::pagingRequest(),
            null,
            PageCursor::afterEntry(10),
        );

        self::assertSame(
            [false, self::MAX_SESSIONS],
            [$this->sessions->has('oldest'), $this->sessions->count()],
        );
        self::assertSame(
            [[ServerEvent::PagingSessionEvicted->value, self::MAX_SESSIONS]],
            array_map(
                static fn(array $record): array => [
                    $record['context'][EventContext::EVENT] ?? null,
                    $record['context'][EventContext::LIMIT] ?? null,
                ],
                $this->logger->records,
            ),
        );
    }

    public function test_an_ended_session_can_no_longer_be_resumed(): void
    {
        $session = self::sessionFor(
            self::pagingRequest(),
            'cookie',
        );
        $this->sessions->add($session);

        $this->subject->end($session);

        self::assertFalse($this->sessions->has('cookie'));
    }

    public function test_a_first_page_keeps_no_window(): void
    {
        $cookie = $this->subject->keep(
            self::pagingRequest(),
            null,
            PageCursor::afterSorted(
                3,
                self::window(),
                3,
            ),
        );

        self::assertSame(
            [null, 0],
            [
                $this->sessions->findByNextCookie($cookie)->cursor()->window,
                $this->budget->held(),
            ],
        );
    }

    public function test_a_later_page_holds_its_window_against_the_budget(): void
    {
        $session = $this->startedSession();
        $window = self::window();

        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                3,
                $window,
                3,
            ),
        );

        self::assertSame(
            [$window, $window->bytes()],
            [
                $session->cursor()->window,
                $this->budget->held(),
            ],
        );
    }

    public function test_pages_resuming_within_one_window_hold_it_once(): void
    {
        $session = $this->startedSession();
        $window = self::window();

        foreach ([1, 2] as $next) {
            $this->subject->keep(
                self::pagingRequest(),
                $session,
                PageCursor::afterSorted(
                    $next,
                    $window,
                    $next,
                ),
            );
        }

        self::assertSame(
            $window->bytes(),
            $this->budget->held(),
        );
    }

    public function test_a_window_already_held_stays_kept_once_the_budget_fills(): void
    {
        $session = $this->startedSession();
        $window = self::window();
        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                1,
                $window,
                1,
            ),
        );
        $others = $this->budget->reserveAnyway(
            intdiv(
                self::BUDGET,
                2,
            ),
            new BudgetShare(
                'other',
                self::BUDGET,
            ),
        );

        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                2,
                $window,
                2,
            ),
        );

        self::assertSame(
            [$window, true],
            [
                $session->cursor()->window,
                $session->keepsWindows(),
            ],
        );
        unset($others);
    }

    public function test_an_evicted_session_lets_go_of_its_window(): void
    {
        $session = $this->startedSession();
        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                3,
                self::window(),
                3,
            ),
        );
        $this->sessions->add(self::sessionFor(
            self::pagingRequest(),
            'newer',
        ));
        unset($session);

        $this->subject->keep(
            self::pagingRequest(),
            null,
            PageCursor::afterEntry(10),
        );

        self::assertSame(
            [self::MAX_SESSIONS, 0],
            [
                $this->sessions->count(),
                $this->budget->held(),
            ],
        );
    }

    public function test_a_new_window_lets_go_of_the_last(): void
    {
        $session = $this->startedSession();
        $last = self::window(10);
        $new = self::window(2);

        foreach ([$last, $new] as $window) {
            $this->subject->keep(
                self::pagingRequest(),
                $session,
                PageCursor::afterSorted(
                    1,
                    $window,
                    1,
                ),
            );
        }

        self::assertSame(
            $new->bytes(),
            $this->budget->held(),
        );
    }

    public function test_a_window_without_room_is_dropped_and_its_session_keeps_no_more(): void
    {
        $session = $this->startedSession();
        $half = intdiv(
            self::BUDGET,
            2,
        );
        $others = $this->budget->reserveAnyway(
            $half,
            new BudgetShare(
                'other',
                self::BUDGET,
            ),
        );

        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                3,
                self::window(),
                3,
            ),
        );

        self::assertSame(
            [null, 3, false, $half],
            [
                $session->cursor()->window,
                $session->cursor()->position,
                $session->keepsWindows(),
                $this->budget->held(),
            ],
        );
        unset($others);
    }

    public function test_an_ended_session_lets_go_of_its_window(): void
    {
        $session = $this->startedSession();
        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                3,
                self::window(),
                3,
            ),
        );

        $this->subject->end($session);
        unset($session);

        self::assertSame(
            0,
            $this->budget->held(),
        );
    }

    public function test_closing_the_connection_lets_go_of_every_window(): void
    {
        $session = $this->startedSession();
        $this->subject->keep(
            self::pagingRequest(),
            $session,
            PageCursor::afterSorted(
                3,
                self::window(),
                3,
            ),
        );
        unset($session);

        $this->sessions->tearDown();

        self::assertSame(
            [0, 0],
            [
                $this->sessions->count(),
                $this->budget->held(),
            ],
        );
    }

    private function startedSession(): PagingSession
    {
        $session = self::sessionFor(
            self::pagingRequest(),
            'cookie',
        );
        $this->sessions->add($session);

        return $session;
    }

    private static function window(int $keys = 5): SortedWindow
    {
        return SortedWindow::of(
            0,
            range(
                1,
                $keys,
            ),
            false,
        );
    }

    private static function pagingRequest(
        string $cookie = '',
        string $filter = '(cn=user)',
    ): PagingRequest {
        return new PagingRequest(
            new PagingControl(
                100,
                $cookie,
            ),
            self::search($filter),
            new ControlBag(),
        );
    }

    private static function search(string $filter): SearchRequest
    {
        return Operations::search(Filters::raw($filter))->base('dc=foo,dc=bar');
    }

    private static function sessionFor(
        PagingRequest $pagingRequest,
        string $cookie,
    ): PagingSession {
        return new PagingSession(
            (new PagingRequestFingerprint())->of($pagingRequest),
            $cookie,
            PageCursor::afterEntry(1),
        );
    }
}
