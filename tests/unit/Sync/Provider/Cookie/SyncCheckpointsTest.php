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
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SyncCheckpointsTest extends TestCase
{
    private const ORIGIN = 'test-origin';

    private InMemoryChangeJournal $journal;

    private SyncCheckpoints $subject;

    protected function setUp(): void
    {
        $this->journal = new InMemoryChangeJournal(new ReplicaId(self::ORIGIN));
        $this->subject = new SyncCheckpoints(new ChangeStream($this->journal));
        $this->append();
        $this->append();
    }

    public function test_the_latest_seq_is_the_journals(): void
    {
        self::assertSame(
            2,
            $this->subject->latestSeq(),
        );
    }

    public function test_a_seq_is_retained_until_the_journal_is_trimmed_past_it(): void
    {
        $before = $this->subject->retainsSince(0);
        $this->append();
        $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        self::assertSame(
            [
                true,
                false,
                true,
            ],
            [
                $before,
                $this->subject->retainsSince(0),
                $this->subject->retainsSince(2),
            ],
        );
    }

    public function test_a_cookie_it_issued_resumes_after_its_seq(): void
    {
        self::assertSame(
            1,
            $this->resumeFrom($this->subject->cookieAt(
                1,
                self::contentKey(),
            )),
        );
    }

    public function test_the_cookie_it_issues_names_this_journal_and_the_content(): void
    {
        $cookie = SyncCookie::decode($this->subject->cookieAt(
            2,
            self::contentKey(),
        ));

        self::assertSame(
            [
                true,
                2,
                self::contentKey(),
                $this->journal->generation(),
            ],
            [
                $cookie->origin->equals(new ReplicaId(self::ORIGIN)),
                $cookie->seq,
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
                    1,
                    self::contentKey(),
                ),
                true,
            ),
            self::contentKey(),
            $this->subject->latestSeq(),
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
            1,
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
            SyncCookie::contentKey(self::searchRequest()->select('cn')),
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
            $this->subject->latestSeq(),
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
    }

    private static function contentKey(): string
    {
        return SyncCookie::contentKey(self::searchRequest());
    }

    private static function searchRequest(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }
}
