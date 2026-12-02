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

namespace FreeDSx\Ldap\Server\PasswordModify;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;

/**
 * Resolves the entry an RFC 3062 request targets: the bound identity when no userIdentity is given, else the named one.
 */
final readonly class PasswordModifyTargetResolver
{
    public function __construct(
        private ReadBackendInterface $backend,
        private BindNameResolverInterface $identityResolver,
    ) {}

    /**
     * The targeted entry, or null when nothing matches.
     *
     * @throws AnswerableExceptionInterface when the target cannot be read or resolved to one entry.
     */
    public function find(
        PasswordModifyRequest $request,
        AuthenticatedTokenInterface $token,
    ): ?Entry {
        if (!$this->isNamed($request)) {
            return $this->backend->get($token->getResolvedDn());
        }

        return $this->identityResolver->resolve(
            $this->nameIn($request->getUsername() ?? ''),
            $this->backend,
        );
    }

    /**
     * Whether the request names its target in a userIdentity.
     */
    public function isNamed(PasswordModifyRequest $request): bool
    {
        return ($request->getUsername() ?? '') !== '';
    }

    /**
     * The userIdentity without an RFC 4513 authorization ID prefix (RFC 3062 leaves the form to the server).
     */
    private function nameIn(string $userIdentity): string
    {
        try {
            return AuthzId::fromString($userIdentity)->getValue();
        } catch (InvalidArgumentException) {
            return $userIdentity;
        }
    }
}
