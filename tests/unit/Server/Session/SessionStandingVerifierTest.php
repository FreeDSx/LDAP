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

namespace Tests\Unit\FreeDSx\Ldap\Server\Session;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\Session\SessionStanding;
use FreeDSx\Ldap\Server\Session\SessionStandingVerifier;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SessionStandingVerifierTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const RENAMED_DN = 'cn=renamed,dc=foo,dc=bar';

    private const MANAGER_DN = 'cn=manager,cn=config';

    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const AUTHORIZER_DN = 'cn=authorizer,dc=foo,dc=bar';

    private const AUTHORIZER_UUID = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

    private const RENAMED_AUTHORIZER_DN = 'cn=renamed-authorizer,dc=foo,dc=bar';

    private ReadEntryInterface&MockObject $entries;

    private TokenRevocationInterface&Stub $nodeRevocation;

    private RecordingLogger $logger;

    private SessionStandingVerifier $subject;

    /**
     * @var array<string, Entry> stored entries, keyed by normalized DN
     */
    private array $stored = [];

    /**
     * @var list<string>|null the attributes the last read by entryUUID asked for
     */
    private ?array $readAttributes = null;

    private bool $mayProxy = true;

    /**
     * @var list<string>|null the normalized DNs the grant lets act as another, or null for every DN
     */
    private ?array $proxyingActors = null;

    /**
     * @var list<string>|null the normalized DNs the grant covers, or null for every DN
     */
    private ?array $grantedTargets = null;

    private ?TokenInterface $grantedActor = null;

    protected function setUp(): void
    {
        $clock = FrozenClock::fromString(self::NOW);
        $this->entries = $this->createMock(ReadEntryInterface::class);
        $this->entries
            ->method('find')
            ->willReturnCallback(fn(Dn $dn): ?Entry => $this->stored[$dn->normalizedString()] ?? null);
        $this->entries
            ->method('exists')
            ->willReturnCallback(fn(Dn $dn): bool => isset($this->stored[$dn->normalizedString()]));
        $this->entries
            ->method('findByUuid')
            ->willReturnCallback(function (
                string $uuid,
                EntryProjection $projection,
            ): ?Entry {
                $this->readAttributes = $projection->attributes;

                foreach ($this->stored as $entry) {
                    if ($entry->getUuid() === $uuid) {
                        return $entry;
                    }
                }

                return null;
            });
        $this->nodeRevocation = $this->createStub(TokenRevocationInterface::class);
        $this->logger = new RecordingLogger();
        $accessControl = $this->createStub(AccessControlInterface::class);
        $accessControl
            ->method('mayUseControl')
            ->willReturnCallback(function (TokenInterface $actor): bool {
                $isProxying = $this->proxyingActors === null || ($actor instanceof BindToken && in_array(
                    $actor->getResolvedDn()->normalizedString(),
                    $this->proxyingActors,
                    true,
                ));

                return $this->mayProxy && $isProxying;
            });
        $accessControl
            ->method('authorizeControl')
            ->willReturnCallback(function (
                TokenInterface $actor,
                Dn $target,
            ): void {
                $this->grantedActor = $actor;
                $isCovered = $this->grantedTargets === null || in_array(
                    $target->normalizedString(),
                    $this->grantedTargets,
                    true,
                );

                if (!$isCovered) {
                    throw new AccessDeniedException('not for this one');
                }
            });
        $accessControl
            ->method('ruleBehind')
            ->willReturn('no proxies');
        $this->subject = new SessionStandingVerifier(
            $this->entries,
            new AccountStateEvaluator(
                clock: $clock,
                lockout: $this->fromContainer(
                    FailureLockout::class,
                    [ClockInterface::class => $clock],
                ),
            ),
            $this->nodeRevocation,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
            new ProxyGrant(
                $accessControl,
                new ManagerElevation(),
            ),
        );
    }

    public function test_a_bound_identity_is_pinned_to_the_entry_at_its_dn(): void
    {
        $this->store(self::USER_DN);
        $token = BindToken::fromDn(self::USER_DN);

        $this->subject->pin($token);

        self::assertSame(
            self::UUID,
            $token->getEntryPin()?->entryUuid,
        );
    }

    public function test_an_identity_already_pinned_is_ended_when_its_dn_holds_another_entry(): void
    {
        $this->store(
            self::USER_DN,
            uuid: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
        );
        $token = BindToken::fromDn(self::USER_DN);
        $token->pinToEntry(new EntryPin(self::UUID));

        $this->subject->pin($token);

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->standingOf($token),
        );
    }

    public function test_an_identity_with_no_entry_at_its_dn_stands_while_none_is_stored_there(): void
    {
        $token = BindToken::fromDn(self::USER_DN);

        $this->subject->pin($token);

        self::assertNotNull($token->getEntryPin());
        self::assertNull($token->getEntryPin()->entryUuid);
        self::assertEquals(
            SessionStanding::current(),
            $this->subject->standingOf($token),
        );
    }

    public function test_an_identity_with_no_entry_at_its_dn_is_ended_once_an_entry_is_stored_there(): void
    {
        $token = BindToken::fromDn(self::USER_DN);
        $this->subject->pin($token);

        $this->store(self::USER_DN);

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Replaced),
            $this->subject->standingOf($token),
        );
    }

    public function test_an_identity_acting_for_another_is_pinned_to_both_entries(): void
    {
        $this->store(self::USER_DN);
        $this->store(
            self::AUTHORIZER_DN,
            uuid: self::AUTHORIZER_UUID,
        );
        $token = $this->actingFor();

        $this->subject->pin($token);

        self::assertSame(
            [self::UUID, self::AUTHORIZER_UUID],
            [$token->getEntryPin()?->entryUuid, $token->getAuthorizingEntryPin()?->entryUuid],
        );
    }

    /**
     * @param array<string, string> $state
     */
    #[DataProvider('authorizingEndProvider')]
    public function test_an_identity_acting_for_another_is_ended_with_the_account_it_acts_for(
        array $state,
        bool $isStored,
        SessionEndedReason $reason,
    ): void {
        $token = $this->pinnedActingFor();
        unset($this->stored[(new Dn(self::AUTHORIZER_DN))->normalizedString()]);
        if ($isStored) {
            $this->store(
                self::AUTHORIZER_DN,
                $state,
                self::AUTHORIZER_UUID,
            );
        }

        self::assertEquals(
            SessionStanding::ended($reason),
            $this->subject->standingOf($token),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, bool, SessionEndedReason}>
     */
    public static function authorizingEndProvider(): iterable
    {
        yield 'deleted' => [
            [],
            false,
            SessionEndedReason::Deleted,
        ];
        yield 'disabled' => [
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            true,
            SessionEndedReason::Disabled,
        ];
    }

    public function test_an_identity_acting_for_another_stands_when_that_account_is_renamed(): void
    {
        $token = $this->pinnedActingFor();
        unset($this->stored[(new Dn(self::AUTHORIZER_DN))->normalizedString()]);
        $this->store(
            'cn=renamed-authorizer,dc=foo,dc=bar',
            uuid: self::AUTHORIZER_UUID,
        );

        self::assertEquals(
            SessionStanding::current(),
            $this->subject->standingOf($token),
        );
    }

    public function test_a_proxied_identity_carrying_the_sessions_pin_is_ended_with_the_session_account(): void
    {
        $token = $this->actingFor();
        $token->pinAuthorizingEntry(new EntryPin(self::AUTHORIZER_UUID));

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->standingOf($token),
        );
    }

    /**
     * @param array<string, string> $state
     */
    #[DataProvider('authorizingEndProvider')]
    public function test_a_proxied_identity_whose_account_can_no_longer_be_used_is_refused_without_ending_the_session(
        array $state,
        bool $isStored,
    ): void {
        $token = $this->pinnedActingFor();
        unset($this->stored[(new Dn(self::USER_DN))->normalizedString()]);
        if ($isStored) {
            $this->store(
                self::USER_DN,
                $state,
            );
        }

        try {
            $this->subject->proxiedStandingOf($token);
            self::fail('The proxied identity should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::AUTHORIZATION_DENIED,
                $e->getCode(),
            );
        }
        self::assertSame(
            [ServerEvent::ProxyAuthorizationDenied->value],
            $this->logger->events(),
        );
    }

    public function test_a_proxied_identity_is_ended_with_the_session_account(): void
    {
        $token = $this->pinnedActingFor();
        unset($this->stored[(new Dn(self::AUTHORIZER_DN))->normalizedString()]);

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->proxiedStandingOf($token),
        );
        self::assertSame(
            [SessionEndedReason::Deleted->value],
            $this->logger->valuesOf(
                ServerEvent::SessionEnded,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_proxied_request_naming_the_session_itself_ends_the_session_with_its_account(): void
    {
        $token = $this->pinned(self::USER_DN);
        $this->stored = [];

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->proxiedStandingOf($token),
        );
    }

    public function test_a_session_acting_for_another_is_ended_once_its_grant_is_withdrawn(): void
    {
        $token = $this->pinnedActingFor();
        $this->mayProxy = false;

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::NotAuthorized),
            $this->subject->standingOf($token),
        );
        self::assertSame(
            [
                [SessionEndedReason::NotAuthorized->value],
                ['no proxies'],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::SessionEnded,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::SessionEnded,
                    EventContext::RULE,
                ),
            ],
        );
    }

    public function test_a_proxied_identity_the_grant_no_longer_covers_is_refused_naming_the_rule(): void
    {
        $token = $this->pinnedActingFor();
        $this->grantedTargets = [];

        try {
            $this->subject->proxiedStandingOf($token);
            self::fail('The proxied identity should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                'Proxied authorization denied.',
                $e->getMessage(),
            );
        }
        self::assertSame(
            ['not for this one'],
            $this->logger->valuesOf(
                ServerEvent::ProxyAuthorizationDenied,
                EventContext::RULE,
            ),
        );
    }

    public function test_a_session_acting_for_another_is_ended_once_its_entry_moves_out_of_the_grant(): void
    {
        $token = $this->pinnedActingFor();
        $this->grantedTargets = [(new Dn(self::USER_DN))->normalizedString()];
        $this->moveUserTo(self::RENAMED_DN);

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::NotAuthorized),
            $this->subject->standingOf($token),
        );
    }

    public function test_a_session_acting_for_another_follows_its_entry_to_a_dn_the_grant_covers(): void
    {
        $token = $this->pinnedActingFor();
        $this->grantedTargets = [(new Dn(self::RENAMED_DN))->normalizedString()];
        $this->moveUserTo(self::RENAMED_DN);

        self::assertSame(
            self::RENAMED_DN,
            $this->subject->standingOf($token)->movedTo?->toString(),
        );
    }

    public function test_the_grant_is_judged_for_the_account_the_session_authenticated_as(): void
    {
        $this->subject->standingOf($this->pinnedActingFor());

        self::assertInstanceOf(
            BindToken::class,
            $this->grantedActor,
        );
        self::assertSame(
            self::AUTHORIZER_DN,
            $this->grantedActor->getResolvedDn()->toString(),
        );
    }

    public function test_a_session_keeps_a_grant_that_still_names_its_authenticating_entry_after_a_rename(): void
    {
        $token = $this->pinnedActingFor();
        $this->proxyingActors = [(new Dn(self::RENAMED_AUTHORIZER_DN))->normalizedString()];
        $this->renameAuthorizer();

        self::assertEquals(
            SessionStanding::current(),
            $this->subject->standingOf($token),
        );
    }

    public function test_a_session_is_ended_once_its_authenticating_entry_moves_out_of_the_grant(): void
    {
        $token = $this->pinnedActingFor();
        $this->proxyingActors = [(new Dn(self::AUTHORIZER_DN))->normalizedString()];
        $this->renameAuthorizer();

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::NotAuthorized),
            $this->subject->standingOf($token),
        );
    }

    public function test_an_account_that_can_no_longer_be_used_ends_the_session_before_its_grant_is_judged(): void
    {
        $token = $this->pinnedActingFor();
        $this->mayProxy = false;
        unset($this->stored[(new Dn(self::AUTHORIZER_DN))->normalizedString()]);

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->standingOf($token),
        );
    }

    public function test_a_session_acting_as_itself_does_not_need_the_grant(): void
    {
        $token = $this->pinned(self::USER_DN);
        $this->mayProxy = false;

        self::assertEquals(
            SessionStanding::current(),
            $this->subject->standingOf($token),
        );
    }

    public function test_a_proxied_identity_whose_grant_is_withdrawn_is_refused_without_ending_the_session(): void
    {
        $token = $this->pinnedActingFor();
        $this->mayProxy = false;

        try {
            $this->subject->proxiedStandingOf($token);
            self::fail('The proxied identity should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::AUTHORIZATION_DENIED,
                $e->getCode(),
            );
        }
        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::SessionEnded,
                EventContext::REASON,
            ),
        );
    }

    public function test_only_the_state_that_ends_a_session_is_read(): void
    {
        $this->subject->standingOf($this->pinned(self::USER_DN));

        self::assertSame(
            ['pwdaccountlockedtime', 'pwdstarttime', 'pwdendtime'],
            $this->readAttributes,
        );
    }

    public function test_an_identity_bound_by_a_bare_username_is_never_looked_up(): void
    {
        $this->entries
            ->expects(self::never())
            ->method('find');

        $this->subject->pin(BindToken::fromUsername('user'));
    }

    public function test_a_node_is_left_to_its_own_registration_check(): void
    {
        $this->entries
            ->expects(self::never())
            ->method('find');
        $this->nodeRevocation
            ->method('isRevoked')
            ->willReturn(true);
        $token = NodeFixture::token(NodeFixture::entry());

        $this->subject->pin($token);

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::NodeRefused),
            $this->subject->standingOf($token),
        );
    }

    public function test_an_identity_whose_entry_is_unchanged_stands(): void
    {
        self::assertEquals(
            SessionStanding::current(),
            $this->subject->standingOf($this->pinned(self::USER_DN)),
        );
    }

    public function test_an_identity_whose_entry_is_gone_is_ended_as_deleted_and_logged(): void
    {
        $token = $this->pinned(self::USER_DN);
        $this->stored = [];

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->standingOf($token),
        );
        self::assertSame(
            [SessionEndedReason::Deleted->value],
            $this->logger->valuesOf(
                ServerEvent::SessionEnded,
                EventContext::REASON,
            ),
        );
    }

    public function test_an_identity_whose_dn_now_holds_another_entry_is_ended_as_deleted(): void
    {
        $token = $this->pinned(self::USER_DN);
        $this->stored = [];
        $this->store(
            self::USER_DN,
            uuid: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
        );

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Deleted),
            $this->subject->standingOf($token),
        );
    }

    /**
     * @param array<string, string> $state
     */
    #[DataProvider('endingStateProvider')]
    public function test_an_account_state_that_refuses_a_bind_ends_the_session(
        array $state,
        SessionEndedReason $reason,
    ): void {
        $token = $this->pinned(self::USER_DN);
        $this->store(
            self::USER_DN,
            $state,
        );

        self::assertEquals(
            SessionStanding::ended($reason),
            $this->subject->standingOf($token),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, SessionEndedReason}>
     */
    public static function endingStateProvider(): iterable
    {
        yield 'a disable' => [
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            SessionEndedReason::Disabled,
        ];
        yield 'before its start time' => [
            [PasswordPolicyOid::NAME_PWD_START_TIME => '20990101000000Z'],
            SessionEndedReason::NotYetValid,
        ];
        yield 'at or after its end time' => [
            [PasswordPolicyOid::NAME_PWD_END_TIME => '20000101000000Z'],
            SessionEndedReason::NoLongerValid,
        ];
    }

    public function test_a_failure_lockout_does_not_end_a_session(): void
    {
        $token = $this->pinned(self::USER_DN);
        $this->store(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => '20260520110000Z'],
        );

        self::assertEquals(
            SessionStanding::current(),
            $this->subject->standingOf($token),
        );
    }

    public function test_an_identity_whose_entry_was_renamed_moves_with_it(): void
    {
        $token = $this->pinned(self::USER_DN);
        $this->stored = [];
        $this->store(self::RENAMED_DN);

        self::assertSame(
            self::RENAMED_DN,
            $this->subject->standingOf($token)->movedTo?->toString(),
        );
    }

    public function test_a_privileged_identity_whose_entry_moved_is_ended_as_moved(): void
    {
        $this->store(self::MANAGER_DN);
        $token = ManagerToken::of(BindToken::fromDn(self::MANAGER_DN));
        $this->subject->pin($token);
        $this->stored = [];
        $this->store('cn=moved-manager,cn=config');

        self::assertEquals(
            SessionStanding::ended(SessionEndedReason::Moved),
            $this->subject->standingOf($token),
        );
    }

    private function actingFor(): BindToken
    {
        return BindToken::fromSasl(
            'user',
            new Dn(self::USER_DN),
            authorizingDn: new Dn(self::AUTHORIZER_DN),
        );
    }

    private function pinnedActingFor(): BindToken
    {
        $this->store(self::USER_DN);
        $this->store(
            self::AUTHORIZER_DN,
            uuid: self::AUTHORIZER_UUID,
        );
        $token = $this->actingFor();
        $this->subject->pin($token);

        return $token;
    }

    private function pinned(string $dn): BindToken
    {
        $this->store($dn);
        $token = BindToken::fromDn($dn);
        $this->subject->pin($token);

        return $token;
    }

    /**
     * @param array<string, string> $state
     */
    private function store(
        string $dn,
        array $state = [],
        string $uuid = self::UUID,
    ): void {
        $entry = Entry::fromArray(
            $dn,
            ['entryUUID' => $uuid] + $state,
        );
        $this->stored[$entry->getDn()->normalizedString()] = $entry;
    }

    private function renameAuthorizer(): void
    {
        unset($this->stored[(new Dn(self::AUTHORIZER_DN))->normalizedString()]);
        $this->store(
            self::RENAMED_AUTHORIZER_DN,
            uuid: self::AUTHORIZER_UUID,
        );
    }

    private function moveUserTo(string $dn): void
    {
        unset($this->stored[(new Dn(self::USER_DN))->normalizedString()]);
        $this->store($dn);
    }
}
