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

namespace FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

/**
 * Answers the right password of a registered node as a wrong one, since a node has no rights to bind with yet.
 *
 * Note: It belongs beneath the password policy, which then counts and delays both alike.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeRefusingAuthenticator implements PasswordAuthenticatableInterface
{
    public function __construct(private PasswordAuthenticatableInterface $authenticator) {}

    /**
     * @throws OperationException
     */
    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        $token = $this->authenticator->authenticate(
            $name,
            $password,
        );
        if (!NodeEntry::isNode($token->getResolvedDn())) {
            return $token;
        }

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        $identity = $this->authenticator->getSaslIdentity(
            $username,
            $mechanism,
        );

        return $identity === null || NodeEntry::isNode($identity->resolvedDn)
            ? null
            : $identity;
    }
}
