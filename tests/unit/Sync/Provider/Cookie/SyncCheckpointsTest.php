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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Cookie;

use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;

final class SyncCheckpointsTest extends TestCase
{
    private const ORIGIN = 'test-origin';

    private InMemoryChangeJournal $journal;

    private SyncCheckpoints $subject;

    /**
     * @var list<JournalPosition>
     */
    private array $positions = [];

    protected function setUp(): void
    {
        $this->journal = new InMemoryChangeJournal(new ReplicaId(self::ORIGIN));
        $this->subject = new SyncCheckpoints(new ChangeStream($this->journal));
        $this->append();
        $this->append();
    }

    public function test_the_head_is_the_journals(): void
    {
        self::assertEquals(
            $this->journal->head(),
            $this->subject->head(),
        );
    }

    public function test_a_position_the_journal_gave_out_can_be_resumed_from(): void
    {
        self::assertTrue($this->subject->canResumeFrom($this->positions[0]));
    }

    public function test_an_unrecognized_position_the_journal_retains_is_logged_and_cannot_be_resumed_from(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects($this->once())
            ->method('log')
            ->with(
                LogLevel::WARNING,
                ServerEvent::SyncHistoryDiverged->messageTemplate(),
                self::callback(fn(array $context): bool => ($context['seq'] ?? null) === 1),
            );

        self::assertFalse($this->checkpointsLoggingTo($logger)->canResumeFrom(new JournalPosition(
            1,
            'lost-token',
        )));
    }

    public function test_a_lapsed_position_cannot_be_resumed_from_and_is_not_logged(): void
    {
        $this->append();
        $this->journal->prune(new RetentionPolicy(maxRecords: 1));
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects($this->never())
            ->method('log');

        self::assertFalse($this->checkpointsLoggingTo($logger)->canResumeFrom($this->positions[0]));
    }

    public function test_a_position_pruned_while_it_is_checked_cannot_be_resumed_from_and_is_not_logged(): void
    {
        $pruned = false;
        $journal = $this->createStub(ChangeJournalInterface::class);
        $journal
            ->method('recognizes')
            ->willReturnCallback(function () use (&$pruned): bool {
                $pruned = true;

                return false;
            });
        $journal
            ->method('retainsSince')
            ->willReturnCallback(function () use (&$pruned): bool {
                return !$pruned;
            });
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects($this->never())
            ->method('log');

        $subject = new SyncCheckpoints(
            new ChangeStream($journal),
            new EventLogger(
                $logger,
                EventLogPolicy::default(),
            ),
        );

        self::assertFalse($subject->canResumeFrom($this->positions[0]));
    }

    public function test_a_cookie_it_issued_resumes_after_its_seq(): void
    {
        self::assertSame(
            1,
            $this->resumeFrom($this->subject->cookieAt(
                $this->positions[0],
                self::contentKey(),
            )),
        );
    }

    public function test_a_cookie_whose_seq_now_names_another_change_resumes_nowhere(): void
    {
        self::assertNull($this->resumeFrom($this->subject->cookieAt(
            new JournalPosition(
                1,
                'lost-token',
            ),
            self::contentKey(),
        )));
    }

    public function test_the_cookie_it_issues_names_this_journal_the_position_and_the_content(): void
    {
        $cookie = SyncCookie::decode($this->subject->cookieAt(
            $this->positions[1],
            self::contentKey(),
        ));

        self::assertEquals(
            [
                true,
                $this->positions[1],
                self::contentKey(),
                $this->journal->generation(),
            ],
            [
                $cookie->origin->equals(new ReplicaId(self::ORIGIN)),
                $cookie->position(),
                $cookie->content,
                $cookie->generation,
            ],
        );
    }

    #[DataProvider('unusableCookies')]
    public function test_an_unusable_cookie_resumes_nowhere(?string $cookie): void
    {
        self::assertNull($this->resumeFrom($cookie));
    }

    public function test_a_reload_hint_resumes_nowhere(): void
    {
        self::assertNull($this->subject->resumeFrom(
            new SyncRequestControl(
                SyncRequestControl::MODE_REFRESH_ONLY,
                $this->subject->cookieAt(
                    $this->positions[0],
                    self::contentKey(),
                ),
                true,
            ),
            self::contentKey(),
        ));
    }

    public function test_a_cookie_from_a_provider_rebuilt_since_resumes_nowhere(): void
    {
        self::assertNull($this->resumeFrom((new SyncCookie(
            new ReplicaId(self::ORIGIN),
            1,
            self::contentKey(),
            'a-generation-this-journal-never-had',
        ))->encode()));
    }

    public function test_a_cookie_past_the_trim_horizon_resumes_nowhere(): void
    {
        $this->append();
        $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        self::assertNull($this->resumeFrom($this->subject->cookieAt(
            $this->positions[0],
            self::contentKey(),
        )));
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function unusableCookies(): iterable
    {
        yield 'no cookie' => [null];
        yield 'an empty cookie' => [''];
        yield 'a malformed cookie' => ['@@not a cookie@@'];
        yield 'a cookie from another origin' => [(new SyncCookie(
            new ReplicaId('other'),
            1,
            self::contentKey(),
        ))->encode()];
        yield 'a cookie ahead of the journal' => [(new SyncCookie(
            new ReplicaId(self::ORIGIN),
            3,
            self::contentKey(),
        ))->encode()];
        yield 'a cookie issued for different content' => [(new SyncCookie(
            new ReplicaId(self::ORIGIN),
            1,
            SyncCookie::contentKey(
                self::searchRequest()->select('cn'),
                self::token(),
                '',
            ),
        ))->encode()];
    }

    private function resumeFrom(?string $cookie): ?int
    {
        return $this->subject->resumeFrom(
            new SyncRequestControl(
                SyncRequestControl::MODE_REFRESH_ONLY,
                $cookie,
            ),
            self::contentKey(),
        );
    }

    private function checkpointsLoggingTo(LoggerInterface $logger): SyncCheckpoints
    {
        return new SyncCheckpoints(
            new ChangeStream($this->journal),
            new EventLogger(
                $logger,
                EventLogPolicy::default(),
            ),
        );
    }

    private function append(): void
    {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::Modify,
            dn: new Dn('cn=a,dc=example,dc=com'),
            entryUuid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            authzId: AuthzId::anonymous(),
        ));
        $this->positions[] = $this->journal->head();
    }

    private static function contentKey(): string
    {
        return SyncCookie::contentKey(
            self::searchRequest(),
            self::token(),
            '',
        );
    }

    private static function token(): TokenInterface
    {
        return BindToken::fromDn('cn=user,dc=example,dc=com');
    }

    private static function searchRequest(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }
}
