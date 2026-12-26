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

namespace FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnexpectedValueException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

use function strlen;

/**
 * Resolves an authorization identity to an entry, and authorizes an identity to assume one (RFC 4370 grant).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AuthzIdResolver
{
    public function __construct(
        private ProxyGrant $grant,
        private ReadBackendInterface $backend,
        private BindNameResolverInterface $identityResolver,
        private AttributeTypeSpelling $spelling,
        private EventLogger $eventLogger,
        private CredentialPolicyGateInterface $credentialPolicy,
        private ProxyTargetPolicy $targets,
    ) {}

    /**
     * Resolve an authzId to its entry, or null when anonymous, malformed, unmatched, a node, or refused by the policy.
     */
    public function resolve(AuthzId $authzId): ?Entry
    {
        $entry = $this->find($authzId);

        // A node is only ever itself: neither a certificate mapping nor a proxy request may name one.
        if ($entry === null || NodeEntry::isNode($entry->getDn())) {
            return null;
        }

        return $this->credentialPolicy->refuses($entry->getDn())
            ? null
            : $entry;
    }

    /**
     * Authorize the authenticated identity to act as the requested authzId, returning the effective token.
     *
     * @throws OperationException when the assumption is not permitted
     */
    public function assume(
        AuthenticatedTokenInterface $token,
        AuthzId $authzId,
    ): TokenInterface {
        // A node only ever acts as itself, whatever proxy grant it holds.
        if ($token instanceof NodeToken && !$this->isAuthenticatedIdentity($authzId, $token)) {
            $this->deny(
                $token,
                $authzId->toString(),
            );
        }
        if ($authzId->isType(AuthzIdType::Anonymous)) {
            return $this->assumeAnonymous(
                $token,
                $authzId,
            );
        }

        // Authorizing as the already-authenticated identity needs no proxy grant (RFC 4513 section 5).
        if ($this->isAuthenticatedIdentity($authzId, $token)) {
            return $token;
        }

        // A proxy request for any other identity needs the grant before its target is resolved.
        $this->assertMayActAsAnother(
            $token,
            $authzId,
        );
        $entry = $this->resolve($authzId);
        if ($entry === null) {
            $this->deny(
                $token,
                $authzId->toString(),
            );
        }
        $proxiedDn = $entry->getDn();

        if ($this->targets->refuses($entry)) {
            $this->deny(
                $token,
                $authzId->toString(),
            );
        }
        $this->authorize(
            $token,
            $proxiedDn,
            $authzId,
        );

        $assumed = BindToken::fromSasl(
            username: $proxiedDn->toString(),
            resolvedDn: $proxiedDn,
            version: $token->getVersion(),
            authorizingDn: $token->getResolvedDn(),
        );
        $uuid = $entry->getUuid();

        // An empty pin would mean no entry holds the DN.
        if ($uuid !== null) {
            $assumed->pinToEntry(new EntryPin($uuid));
        }
        // The proxied identity stands only while the session's own account does.
        $pin = $token instanceof BindToken
            ? $token->getEntryPin()
            : null;
        if ($pin !== null) {
            $assumed->pinAuthorizingEntry($pin);
        }

        return $assumed;
    }

    /**
     * Record the denial (with the attempted authzId for audit) and throw a generic denial to the client.
     *
     * @param ?AccessDeniedException $refusal The access rule's refusal, or null when something else denied it.
     *
     * @throws OperationException
     */
    public function deny(
        TokenInterface $token,
        string $authzId,
        ?AccessDeniedException $refusal = null,
    ): never {
        $exception = new OperationException(
            'Proxied authorization denied.',
            ResultCode::AUTHORIZATION_DENIED,
        );
        $this->eventLogger->recordFailure(
            ServerEvent::ProxyAuthorizationDenied,
            $exception,
            [
                EventContext::CONTROL_OIDS => [Control::OID_PROXY_AUTHORIZATION],
                EventContext::AUTHZ_ID => $authzId,
                ...EventLogger::ruleContext($refusal),
            ],
            subject: $token,
        );

        throw $exception;
    }

    private function find(AuthzId $authzId): ?Entry
    {
        if ($authzId->isType(AuthzIdType::Dn) && strlen($authzId->getValue()) > Dn::MAX_LENGTH) {
            return null;
        }

        try {
            return match (true) {
                $authzId->isType(AuthzIdType::Dn) => $this->backend->get($this->spelling->dn(new Dn($authzId->getValue()))),
                $authzId->isType(AuthzIdType::Username) => $this->identityResolver->resolve(
                    $authzId->getValue(),
                    $this->backend,
                ),
                default => null,
            };
        } catch (OperationException|UnexpectedValueException|InvalidArgumentException) {
            return null;
        }
    }

    /**
     * Assume the anonymous identity (an empty authzId), which still requires the proxy-auth grant.
     *
     * @throws OperationException when the assumption is not permitted
     */
    private function assumeAnonymous(
        AuthenticatedTokenInterface $token,
        AuthzId $authzId,
    ): TokenInterface {
        $this->assertMayActAsAnother(
            $token,
            $authzId,
        );
        $this->authorize(
            $token,
            new Dn(''),
            $authzId,
        );

        return new AnonToken(
            null,
            $token->getVersion(),
            $token->getResolvedDn(),
        );
    }

    /**
     * Whether the authzId already names the authenticated identity, so no proxy assumption is involved.
     */
    private function isAuthenticatedIdentity(
        AuthzId $authzId,
        AuthenticatedTokenInterface $token,
    ): bool {
        if ($authzId->isType(AuthzIdType::Username)) {
            return $authzId->getValue() === $token->getUsername()
                || $this->resolvesTo(
                    $authzId,
                    $token->getResolvedDn(),
                );
        }

        return $authzId->isType(AuthzIdType::Dn)
            && $this->isSameDn($authzId->getValue(), $token->getResolvedDn());
    }

    /**
     * Whether a username resolves to the bound entry, whatever its case or the name bound with.
     */
    private function resolvesTo(
        AuthzId $authzId,
        Dn $resolvedDn,
    ): bool {
        return $this->resolve($authzId)?->getDn()->normalizedString() === $resolvedDn->normalizedString();
    }

    private function isSameDn(
        string $candidate,
        Dn $resolvedDn,
    ): bool {
        if (strlen($candidate) > Dn::MAX_LENGTH) {
            return false;
        }

        try {
            $normalized = $this->spelling->dn(new Dn($candidate))->normalizedString();
        } catch (InvalidArgumentException|UnexpectedValueException) {
            return false;
        }

        return $normalized === $resolvedDn->normalizedString();
    }

    /**
     * @throws OperationException
     */
    private function assertMayActAsAnother(
        AuthenticatedTokenInterface $token,
        AuthzId $authzId,
    ): void {
        try {
            $this->grant->assertMayActAsAnother($token);
        } catch (AccessDeniedException $e) {
            $this->deny(
                $token,
                $authzId->toString(),
                $e,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function authorize(
        AuthenticatedTokenInterface $token,
        Dn $proxiedDn,
        AuthzId $authzId,
    ): void {
        try {
            $this->grant->assertCovers(
                $token,
                $proxiedDn,
            );
        } catch (AccessDeniedException $e) {
            $this->deny(
                $token,
                $authzId->toString(),
                $e,
            );
        }
    }
}
