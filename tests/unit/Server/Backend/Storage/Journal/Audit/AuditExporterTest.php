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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditExporter;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\SecretRedaction;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\FailingAuditSink;
use Tests\Support\FreeDSx\Ldap\Logging\FailingLogger;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class AuditExporterTest extends TestCase
{
    private CapturingAuditSink $sink;

    private RecordingLogger $logger;

    private AuditExporter $subject;

    protected function setUp(): void
    {
        $this->sink = new CapturingAuditSink();
        $this->logger = new RecordingLogger();
        $this->subject = new AuditExporter(
            $this->sink,
            new SecretRedaction((new SchemaConfig())->resolve()),
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_a_range_longer_than_one_read_is_sent_in_full(): void
    {
        $journal = new InMemoryChangeJournal();
        $total = ChangeJournalInterface::DEFAULT_READ_LIMIT + 1;

        for ($i = 0; $i < $total; $i++) {
            $journal->append($this->change());
        }
        $this->subject->exportRange(
            $journal,
            0,
            $total,
        );

        self::assertCount(
            $total,
            $this->sink->written,
        );
    }

    public function test_a_failed_read_is_recorded_with_the_first_seq_not_sent(): void
    {
        $journal = $this->createStub(ChangeJournalInterface::class);
        $journal->method('read')->willThrowException(new RuntimeException('the database went away'));

        $this->subject->exportRange(
            $journal,
            4,
            6,
        );

        self::assertSame(
            [5],
            $this->logger->valuesOf(
                ServerEvent::AuditWriteFailed,
                EventContext::SEQ,
            ),
        );
    }

    public function test_a_seq_pruned_before_it_was_sent_is_recorded_as_not_retained(): void
    {
        $journal = new InMemoryChangeJournal();
        $journal->append($this->change());
        $journal->append($this->change());
        $journal->append($this->change());
        $journal->prune(new RetentionPolicy(maxRecords: 1));

        $this->subject->exportRange(
            $journal,
            0,
            3,
        );

        self::assertSame(
            [[1], ['not_retained'], 1],
            [
                $this->logger->valuesOf(
                    ServerEvent::AuditWriteFailed,
                    EventContext::SEQ,
                ),
                $this->logger->valuesOf(
                    ServerEvent::AuditWriteFailed,
                    EventContext::REASON,
                ),
                count($this->sink->written),
            ],
        );
    }

    public function test_a_range_the_journal_ends_short_of_is_recorded_as_not_retained(): void
    {
        $journal = new InMemoryChangeJournal();
        $journal->append($this->change());

        $this->subject->exportRange(
            $journal,
            0,
            2,
        );

        self::assertSame(
            [2],
            $this->logger->valuesOf(
                ServerEvent::AuditWriteFailed,
                EventContext::SEQ,
            ),
        );
    }

    public function test_a_failing_logger_does_not_escape_the_export(): void
    {
        $subject = new AuditExporter(
            new FailingAuditSink(),
            new SecretRedaction(new Schema()),
            new EventLogger(
                new FailingLogger(),
                EventLogPolicy::default(),
            ),
        );
        $journal = new InMemoryChangeJournal();

        $subject->export([$journal->append($this->change())]);

        self::assertSame(
            1,
            $journal->latestSeq(),
        );
    }

    #[DataProvider('secretProvider')]
    public function test_a_secret_never_reaches_the_sink(string $secret): void
    {
        $journal = new InMemoryChangeJournal();

        $this->subject->export([$journal->append($this->change()->withPreImage(Entry::fromArray(
            'cn=a,dc=example,dc=com',
            [
                $secret => 'secret',
                'cn;lang-en' => 'a',
                'acmeUndefined' => 'b',
            ],
        )))]);

        self::assertSame(
            [
                'cn;lang-en' => ['a'],
                'acmeUndefined' => ['b'],
            ],
            $this->sink->written[0]->change->preImage?->toArray(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function secretProvider(): iterable
    {
        yield 'the password' => ['userPassword'];
        yield 'the password in another case' => ['USERPASSWORD'];
        yield 'the password with an option' => ['userPassword;x-tagged'];
        yield 'the password by its OID' => ['2.5.4.35'];
        yield 'the private key' => ['userPKCS12'];
        yield 'the password history' => ['pwdHistory'];
        yield 'the SCRAM secret' => ['freeDSxScramMockSecret'];
        yield 'the credential of a node' => ['freeDSxNodeCredentialCurrent'];
        yield 'the next credential of a node' => ['freeDSxNodeCredentialPending'];
    }

    private function change(): PendingChange
    {
        return new PendingChange(
            changeType: ChangeType::Add,
            dn: new Dn('cn=a,dc=example,dc=com'),
            entryUuid: '11111111-1111-4111-8111-111111111111',
            authzId: AuthzId::anonymous(),
        );
    }
}
