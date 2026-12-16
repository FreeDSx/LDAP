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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ForwardStateException;
use FreeDSx\Ldap\Exception\ForwardStateRejectedException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\ForwardStateSenderInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwarder;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class PasswordPolicyForwarderTest extends TestCase
{
    use ServerContainerTrait;

    private const DN = 'cn=foo,dc=example,dc=com';

    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const UUID_A = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    private const UUID_B = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

    private const SERVER_OWNED_UUID = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';

    private const PASSWORD_VERSION = '20260101000000.250000Z';

    private ReplicaPasswordStateStoreInterface $store;

    private ForwardStateSenderInterface&MockObject $sender;

    /**
     * @var list<ForwardPasswordPolicyStateRequest>
     */
    private array $sent;

    private PasswordPolicyForwarder $subject;

    protected function setUp(): void
    {
        // Both resolve from the memoised container, so the state store shares the storage holding the subjects.
        $storage = $this->fromContainer(WriteEntryInterface::class);
        $subjects = [
            self::DN => self::UUID,
            'cn=a,dc=example,dc=com' => self::UUID_A,
            'cn=b,dc=example,dc=com' => self::UUID_B,
            'cn=server,cn=config' => self::SERVER_OWNED_UUID,
        ];
        foreach ($subjects as $subject => $uuid) {
            $dn = new Dn($subject);
            $storage->store(new Entry(
                $dn,
                new Attribute('cn', $dn->getRdn()->getValue()),
                new Attribute('entryUUID', $uuid),
            ));
        }

        $this->store = $this->fromContainer(ReplicaPasswordStateStoreInterface::class);
        $this->sent = [];
        $this->sender = $this->createMock(ForwardStateSenderInterface::class);

        $this->subject = new PasswordPolicyForwarder(
            $this->store,
            $this->sender,
            NamingContextRegistry::forServer(),
        );
    }

    public function test_the_state_of_a_server_owned_entry_stays_on_the_replica(): void
    {
        $this->recordSends();
        $this->seedFailure(
            '20260520120000Z',
            self::SERVER_OWNED_UUID,
        );

        self::assertSame(
            [0, [], [], ['20260520120000Z']],
            [
                $this->subject->forwardOnce(),
                $this->sent,
                $this->store->listUnforwarded(),
                $this->store->load(self::SERVER_OWNED_UUID)->toArray()[PasswordPolicyOid::NAME_PWD_FAILURE_TIME] ?? [],
            ],
        );
    }

    public function test_a_server_owned_entry_left_on_the_replica_does_not_hold_back_the_others(): void
    {
        $this->recordSends();
        $this->seedFailure(
            '20260520120000Z',
            self::SERVER_OWNED_UUID,
        );
        $this->seedFailure('20260520120100Z');

        self::assertSame(
            [1, [self::UUID]],
            [
                $this->subject->forwardOnce(),
                array_map(
                    static fn(ForwardPasswordPolicyStateRequest $request): string => $request->getEntryUuid(),
                    $this->sent,
                ),
            ],
        );
    }

    public function test_it_forwards_pending_state_and_advances_the_watermark(): void
    {
        $this->recordSends();
        $this->seedFailure('20260520120000Z');

        $forwarded = $this->subject->forwardOnce();

        self::assertSame(
            1,
            $forwarded,
        );
        self::assertCount(
            1,
            $this->sent,
        );
        self::assertSame(
            self::UUID,
            $this->sent[0]->getEntryUuid(),
        );
        self::assertSame(
            ['20260520120000Z'],
            array_map(
                static fn($time): string => GeneralizedTime::format($time),
                $this->sent[0]->getFailureTimes(),
            ),
        );
        self::assertSame(
            [],
            $this->store->listUnforwarded(),
        );
    }

    public function test_the_position_the_primary_acknowledges_lets_a_sync_past_it_drop_the_state(): void
    {
        $this->recordSends(self::position(5));
        $this->seedFailure('20260520120000Z');
        $this->subject->forwardOnce();

        $this->store->recordSyncedThrough(self::position(5));

        self::assertTrue($this->store->load(self::UUID)->isEmpty());
    }

    public function test_a_forward_the_primary_names_no_position_for_stays_when_the_sync_moves_on(): void
    {
        $this->recordSends();
        $this->seedFailure('20260520120000Z');
        $this->subject->forwardOnce();

        $this->store->recordSyncedThrough(self::position(100));

        self::assertFalse($this->store->load(self::UUID)->isEmpty());
    }

    public function test_the_state_of_a_server_owned_entry_stays_when_the_sync_moves_on(): void
    {
        $this->recordSends(self::position(5));
        $this->seedFailure(
            '20260520120000Z',
            self::SERVER_OWNED_UUID,
        );
        $this->subject->forwardOnce();

        $this->store->recordSyncedThrough(self::position(100));

        self::assertFalse($this->store->load(self::SERVER_OWNED_UUID)->isEmpty());
    }

    public function test_it_forwards_the_password_version_the_state_was_recorded_against(): void
    {
        $this->recordSends();
        $this->seedFailure(
            '20260520120000Z',
            self::UUID,
            GeneralizedTime::parse(self::PASSWORD_VERSION),
        );

        $this->subject->forwardOnce();

        self::assertEquals(
            GeneralizedTime::parse(self::PASSWORD_VERSION),
            $this->sent[0]->getPasswordVersion(),
        );
    }

    public function test_it_forwards_the_grace_logins_used_on_the_replica(): void
    {
        $this->recordSends();
        $this->store->atomicMutate(
            self::UUID,
            null,
            static fn(): OperationalChanges => OperationalChanges::of(Change::replace(
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                '20260520120000.250000Z',
            )),
        );

        $this->subject->forwardOnce();

        self::assertEquals(
            [GeneralizedTime::parse('20260520120000.250000Z')],
            $this->sent[0]->getGraceUseTimes(),
        );
    }

    public function test_it_drains_every_pending_subject(): void
    {
        $this->recordSends();
        $this->seedFailure('20260520120000Z', self::UUID_A);
        $this->seedFailure('20260520120000Z', self::UUID_B);

        self::assertSame(
            2,
            $this->subject->forwardOnce(),
        );
        self::assertSame(
            [],
            $this->store->listUnforwarded(),
        );
    }

    public function test_a_subject_replaced_at_its_dn_leaves_nothing_to_forward(): void
    {
        $this->recordSends();
        $this->seedFailure('20260520120000Z');

        $this->fromContainer(WriteEntryInterface::class)->store(new Entry(
            new Dn(self::DN),
            new Attribute('cn', 'foo'),
            new Attribute('entryUUID', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'),
        ));

        self::assertSame(
            0,
            $this->subject->forwardOnce(),
        );
        self::assertSame(
            [],
            $this->sent,
        );
    }

    public function test_a_renamed_subject_is_forwarded_under_its_own_entry_uuid(): void
    {
        $this->recordSends();
        $this->seedFailure('20260520120000Z');

        $this->fromContainer(WriteEntryInterface::class)->renameSubtree(
            new Dn(self::DN),
            new Dn('cn=renamed,dc=example,dc=com'),
        );
        $this->subject->forwardOnce();

        self::assertSame(
            [self::UUID],
            array_map(
                static fn(ForwardPasswordPolicyStateRequest $request): string => $request->getEntryUuid(),
                $this->sent,
            ),
        );
    }

    public function test_a_send_failure_leaves_the_subject_pending(): void
    {
        $this->sender
            ->method('send')
            ->willThrowException(new ForwardStateException('primary is unreachable'));
        $this->seedFailure('20260520120000Z');

        $this->expectException(ForwardStateException::class);

        try {
            $this->subject->forwardOnce();
        } finally {
            self::assertCount(
                1,
                $this->store->listUnforwarded(),
            );
        }
    }

    public function test_a_subject_the_primary_refuses_does_not_hold_back_the_others(): void
    {
        $this->sender
            ->method('send')
            ->willReturnCallback(function (ForwardPasswordPolicyStateRequest $request): void {
                if ($request->getEntryUuid() === self::UUID_A) {
                    throw new ForwardStateRejectedException('Access denied.', ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
                }

                $this->sent[] = $request;
            });
        $this->seedFailure('20260520120000Z', self::UUID_A);
        $this->seedFailure('20260520120000Z', self::UUID_B);

        $forwarded = $this->subject->forwardOnce();

        self::assertSame(
            1,
            $forwarded,
        );
        self::assertSame(
            [self::UUID_B],
            array_map(
                static fn(ForwardPasswordPolicyStateRequest $request): string => $request->getEntryUuid(),
                $this->sent,
            ),
        );
        self::assertSame(
            ['cn=a,dc=example,dc=com'],
            array_map(
                static fn($pending): string => $pending->dn->toString(),
                $this->store->listUnforwarded(),
            ),
        );
    }

    public function test_a_refused_subject_is_retried_on_a_widening_gap_rather_than_every_drain(): void
    {
        $attempts = 0;
        $this->sender
            ->method('send')
            ->willReturnCallback(static function () use (&$attempts): void {
                $attempts++;

                throw new ForwardStateRejectedException('Access denied.', ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
            });
        $this->seedFailure('20260520120000Z');

        for ($drain = 1; $drain <= 8; $drain++) {
            $this->subject->forwardOnce();
        }

        // Attempted on drains 1, 2, 4 and 8 only.
        self::assertSame(
            4,
            $attempts,
        );
        self::assertCount(
            1,
            $this->store->listUnforwarded(),
        );
    }

    public function test_a_refused_subject_is_attempted_again_as_soon_as_its_state_changes(): void
    {
        $attempts = 0;
        $this->sender
            ->method('send')
            ->willReturnCallback(static function () use (&$attempts): void {
                $attempts++;

                throw new ForwardStateRejectedException('Access denied.', ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
            });
        $this->seedFailure('20260520120000Z');

        $this->subject->forwardOnce();
        $this->subject->forwardOnce();
        $this->subject->forwardOnce();
        // A new observation moves the subject on, so the widening gap no longer applies to it.
        $this->seedFailure('20260520120500Z');
        $this->subject->forwardOnce();

        self::assertSame(
            3,
            $attempts,
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::sqlite();
    }

    private function recordSends(?PrimaryPosition $acknowledged = null): void
    {
        $this->sender
            ->method('send')
            ->willReturnCallback(function (ForwardPasswordPolicyStateRequest $request) use ($acknowledged): ?PrimaryPosition {
                $this->sent[] = $request;

                return $acknowledged;
            });
    }

    private static function position(int $seq): PrimaryPosition
    {
        return new PrimaryPosition(
            'primary',
            'generation',
            $seq,
        );
    }

    private function seedFailure(
        string $time,
        string $uuid = self::UUID,
        ?DateTimeImmutable $version = null,
    ): void {
        $this->store->atomicMutate(
            $uuid,
            $version,
            static fn(): OperationalChanges => OperationalChanges::of(Change::replace(
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                $time,
            )),
        );
    }
}
