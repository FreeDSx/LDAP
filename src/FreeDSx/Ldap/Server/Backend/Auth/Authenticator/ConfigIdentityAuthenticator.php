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

namespace FreeDSx\Ldap\Server\Backend\Auth\Authenticator;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

/**
 * Authenticates the manager and the registered nodes against their stored entries ahead of any other authenticator.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigIdentityAuthenticator implements PasswordAuthenticatableInterface
{
    /**
     * @param PasswordAuthenticatableInterface|null $custom An operator's authenticator for every other name, if any.
     */
    public function __construct(
        private PasswordAuthenticatableInterface $stored,
        private ?PasswordAuthenticatableInterface $custom,
        private ManagerElevation $manager,
        private NodeElevation $nodes,
    ) {}

    /**
     * @throws OperationException
     */
    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        if ($this->isConfigName($name)) {
            $this->nodes->assertAdmitsName($name);

            return $this->elevate($this->stored->authenticate(
                $name,
                $password,
            ));
        }

        $token = ($this->custom ?? $this->stored)->authenticate(
            $name,
            $password,
        );
        if (!$this->isConfigIdentity($token->getResolvedDn())) {
            return $token;
        }
        if ($this->custom !== null) {
            $this->refuseAuthenticatingElsewhere();
        }

        return $this->elevate($token);
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        if ($this->isConfigName($username)) {
            return $this->stored->getSaslIdentity(
                $username,
                $mechanism,
            );
        }
        // A SCRAM salt would tell a DN apart from an identity naming the same account.
        if ($mechanism->isScram() && Dn::isValid($username)) {
            return null;
        }

        $identity = ($this->custom ?? $this->stored)->getSaslIdentity(
            $username,
            $mechanism,
        );

        // Only the stored entry may say who the manager or a node is.
        return $identity !== null && $this->custom !== null && $this->isConfigIdentity($identity->resolvedDn)
            ? null
            : $identity;
    }

    /**
     * @throws OperationException
     */
    private function elevate(AuthenticatedTokenInterface $token): AuthenticatedTokenInterface
    {
        return $this->nodes->elevate(
            $this->manager->elevate($token),
            mechanism: null,
        );
    }

    private function isConfigName(string $name): bool
    {
        return $this->manager->isManagerName($name) || $this->nodes->isNodeName($name);
    }

    private function isConfigIdentity(Dn $dn): bool
    {
        return $this->manager->isManager($dn) || $this->nodes->isNode($dn);
    }

    /**
     * @throws OperationException
     */
    private function refuseAuthenticatingElsewhere(): never
    {
        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }
}
