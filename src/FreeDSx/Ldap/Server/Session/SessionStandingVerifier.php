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

namespace FreeDSx\Ldap\Server\Session;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdType;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\PrivilegedTokenInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;

/**
 * Decides whether a session's bound account still stands, by the entryUUID it bound as rather than its DN.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SessionStandingVerifier implements SessionStandingInterface
{
    private EntryProjection $stateProjection;

    private EntryProjection $uuidProjection;

    public function __construct(
        private ReadEntryInterface $entries,
        private AccountStateEvaluator $accountStates,
        private TokenRevocationInterface $nodeRevocation,
        private EventLogger $events,
        private ProxyGrant $grant,
    ) {
        $this->stateProjection = self::stateProjection();
        $this->uuidProjection = new EntryProjection(
            [Attribute::normalizeName(AttributeTypeOid::NAME_ENTRY_UUID)],
            0,
        );
    }

    public function pin(TokenInterface $token): void
    {
        if (!self::isTracked($token)) {
            return;
        }
        if ($token->getEntryPin() === null) {
            $token->pinToEntry($this->pinAt($token->getResolvedDn()));
        }
        $authorizingDn = $token->getAuthorizingDn();

        if ($authorizingDn !== null && $token->getAuthorizingEntryPin() === null) {
            $token->pinAuthorizingEntry($this->pinAt($authorizingDn));
        }
    }

    public function standingOf(TokenInterface $token): SessionStanding
    {
        if ($token instanceof NodeToken) {
            return $this->nodeRevocation->isRevoked($token)
                ? SessionStanding::ended(SessionEndedReason::NodeRefused)
                : SessionStanding::current();
        }
        if (!$token instanceof BindToken) {
            return SessionStanding::current();
        }
        $authorizingEnd = $this->authorizingEndOf($token);
        $standing = $authorizingEnd === null
            ? $this->standingOfPin(
                $token,
                $token->getEntryPin(),
            )
            : SessionStanding::ended($authorizingEnd);
        $refusal = $this->grantRefusalOf(
            $token,
            $standing,
        );

        if ($refusal !== null) {
            $standing = SessionStanding::ended(SessionEndedReason::NotAuthorized);
        }
        if ($standing->endedBy !== null) {
            $this->recordEnded(
                $token,
                $standing->endedBy,
                $refusal,
            );
        }

        return $standing;
    }

    /**
     * The session's own account ends the session, while the account it acts as only refuses the operation (RFC 4370 §3).
     */
    public function proxiedStandingOf(TokenInterface $token): SessionStanding
    {
        if (!self::isActingForAnother($token)) {
            return $this->standingOf($token);
        }
        $authorizingEnd = $this->authorizingEndOf($token);

        if ($authorizingEnd !== null) {
            $this->recordEnded(
                $token,
                $authorizingEnd,
            );

            return SessionStanding::ended($authorizingEnd);
        }
        $standing = $this->standingOfPin(
            $token,
            $token->getEntryPin(),
        );
        $refusal = $this->grantRefusalOf(
            $token,
            $standing,
        );

        if ($standing->endedBy !== null || $refusal !== null) {
            $this->refuseProxy(
                $token,
                $refusal,
            );
        }

        return $standing;
    }

    private function grantRefusalOf(
        BindToken $token,
        SessionStanding $standing,
    ): ?AccessDeniedException {
        $authorizingDn = $token->getAuthorizingDn();

        if ($authorizingDn === null || $standing->endedBy !== null) {
            return null;
        }

        try {
            $this->grant->assertStillHolds(
                $this->currentDnOf(
                    $token->getAuthorizingEntryPin(),
                    $authorizingDn,
                ),
                $standing->movedTo ?? $token->getResolvedDn(),
            );
        } catch (AccessDeniedException $e) {
            return $e;
        }

        return null;
    }

    private function currentDnOf(
        ?EntryPin $pin,
        Dn $dn,
    ): Dn {
        $uuid = $pin?->entryUuid;

        if ($uuid === null) {
            return $dn;
        }

        return $this->entries->findByUuid(
            $uuid,
            $this->uuidProjection,
        )?->getDn() ?? $dn;
    }

    private function standingOfPin(
        BindToken $token,
        ?EntryPin $pin,
    ): SessionStanding {
        if ($pin === null) {
            return SessionStanding::current();
        }
        if ($pin->entryUuid !== null) {
            return $this->standingOfEntry(
                $token,
                $pin->entryUuid,
            );
        }

        // No entry held the DN at bind, and one stored there since is another identity.
        return $this->entries->exists($token->getResolvedDn()->normalize())
            ? SessionStanding::ended(SessionEndedReason::Replaced)
            : SessionStanding::current();
    }

    private function standingOfEntry(
        BindToken $token,
        string $uuid,
    ): SessionStanding {
        $entry = $this->entries->findByUuid(
            $uuid,
            $this->stateProjection,
        );
        if ($entry === null) {
            return SessionStanding::ended(SessionEndedReason::Deleted);
        }
        $reason = $this->endingStateOf($entry);

        if ($reason !== null) {
            return SessionStanding::ended($reason);
        }

        return $this->followed(
            $token,
            $entry->getDn(),
        );
    }

    /**
     * Only the authorizing account's own state, as where its entry now is matters to the grant alone.
     *
     * @throws OperationException when the stored state cannot be read
     */
    private function authorizingEndOf(BindToken $token): ?SessionEndedReason
    {
        $pin = $token->getAuthorizingEntryPin();
        $dn = $token->getAuthorizingDn();

        if ($pin === null || $dn === null) {
            return null;
        }
        if ($pin->entryUuid === null) {
            return $this->entries->exists($dn->normalize())
                ? SessionEndedReason::Replaced
                : null;
        }
        $entry = $this->entries->findByUuid(
            $pin->entryUuid,
            $this->stateProjection,
        );

        return $entry === null
            ? SessionEndedReason::Deleted
            : $this->endingStateOf($entry);
    }

    private function pinAt(Dn $dn): EntryPin
    {
        return new EntryPin($this->entries->find(
            $dn->normalize(),
            $this->uuidProjection,
        )?->getUuid());
    }

    /**
     * Read only when the entry holds any of the projected state, as most entries hold none of it.
     *
     * @throws OperationException when the stored state cannot be read
     */
    private function endingStateOf(Entry $entry): ?SessionEndedReason
    {
        if ($entry->getAttributes() === []) {
            return null;
        }

        return SessionEndedReason::forState(
            $this->accountStates->ungovernedStateOf(UserPasswordState::fromEntry($entry)),
        );
    }

    private function followed(
        BindToken $token,
        Dn $entryDn,
    ): SessionStanding {
        $isSameDn = self::isSameDn(
            $entryDn,
            $token->getResolvedDn(),
        );

        if ($isSameDn) {
            return SessionStanding::current();
        }

        // A privileged identity is defined by its DN, which its entry no longer holds.
        return $token instanceof PrivilegedTokenInterface
            ? SessionStanding::ended(SessionEndedReason::Moved)
            : SessionStanding::moved($entryDn);
    }

    private function recordEnded(
        BindToken $token,
        SessionEndedReason $reason,
        ?AccessDeniedException $refusal = null,
    ): void {
        $this->events->record(
            ServerEvent::SessionEnded,
            [
                EventContext::DN => $token->getResolvedDn()->toString(),
                EventContext::REASON => $reason->value,
                ...EventLogger::ruleContext($refusal),
            ],
            $token,
        );
    }

    /**
     * @throws OperationException
     */
    private function refuseProxy(
        BindToken $token,
        ?AccessDeniedException $refusal,
    ): never {
        $exception = new OperationException(
            'Proxied authorization denied.',
            ResultCode::AUTHORIZATION_DENIED,
        );
        $this->events->recordFailure(
            ServerEvent::ProxyAuthorizationDenied,
            $exception,
            [
                EventContext::CONTROL_OIDS => [Control::OID_PROXY_AUTHORIZATION],
                EventContext::AUTHZ_ID => 'dn:' . $token->getResolvedDn()->toString(),
                ...EventLogger::ruleContext($refusal),
            ],
            subject: $token,
        );

        throw $exception;
    }

    /**
     * Compared as written first, which spares normalizing the entry's DN on every request.
     */
    private static function isSameDn(
        Dn $entryDn,
        Dn $dn,
    ): bool {
        return $entryDn->toString() === $dn->toString()
            || $entryDn->equals($dn);
    }

    /**
     * @phpstan-assert-if-true BindToken $token
     */
    private static function isActingForAnother(TokenInterface $token): bool
    {
        return $token instanceof BindToken
            && !$token instanceof NodeToken
            && $token->getAuthorizingDn() !== null;
    }

    /**
     * @phpstan-assert-if-true BindToken $token
     */
    private static function isTracked(TokenInterface $token): bool
    {
        return $token instanceof BindToken
            && !$token instanceof NodeToken
            && $token->getAuthzId()->isType(AuthzIdType::Dn);
    }

    /**
     * Only the state that ends a session.
     */
    private static function stateProjection(): EntryProjection
    {
        return new EntryProjection(
            array_map(
                Attribute::normalizeName(...),
                [
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::NAME_PWD_START_TIME,
                    PasswordPolicyOid::NAME_PWD_END_TIME,
                ],
            ),
            0,
        );
    }
}
