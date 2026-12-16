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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\JournalForwardAcknowledgement;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use PHPUnit\Framework\TestCase;

final class JournalForwardAcknowledgementTest extends TestCase
{
    private InMemoryChangeJournal $journal;

    private JournalForwardAcknowledgement $subject;

    protected function setUp(): void
    {
        $this->journal = new InMemoryChangeJournal(new ReplicaId('primary'));
        $this->subject = new JournalForwardAcknowledgement(new SyncCheckpoints(new ChangeStream($this->journal)));
    }

    public function test_it_names_the_journals_latest_position(): void
    {
        $this->appendChange();
        $this->appendChange();

        self::assertEquals(
            new PrimaryPosition(
                'primary',
                $this->journal->generation(),
                2,
            ),
            PrimaryPosition::fromCookie($this->subject->position()),
        );
    }

    private function appendChange(): void
    {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::Modify,
            dn: new Dn('cn=user,dc=foo,dc=bar'),
            entryUuid: '11111111-1111-4111-8111-111111111111',
            authzId: AuthzId::anonymous(),
        ));
    }
}
