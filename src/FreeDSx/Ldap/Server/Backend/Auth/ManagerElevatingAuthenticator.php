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
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

/**
 * Authenticates the manager against its stored entry ahead of any other authenticator, then elevates it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ManagerElevatingAuthenticator implements PasswordAuthenticatableInterface
{
    /**
     * @param PasswordAuthenticatableInterface|null $custom An operator's authenticator for every other name, if any.
     */
    public function __construct(
        private PasswordAuthenticatableInterface $stored,
        private ?PasswordAuthenticatableInterface $custom,
        private ManagerElevation $elevation,
    ) {}

    /**
     * @throws OperationException
     */
    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        if ($this->elevation->isManagerName($name)) {
            return $this->elevation->elevate($this->stored->authenticate(
                $name,
                $password,
            ));
        }

        $token = ($this->custom ?? $this->stored)->authenticate(
            $name,
            $password,
        );
        if (!$this->elevation->isManager($token->getResolvedDn())) {
            return $token;
        }
        if ($this->custom !== null) {
            $this->refuseAuthenticatingTheManagerElsewhere();
        }

        return $this->elevation->elevate($token);
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        if ($this->elevation->isManagerName($username)) {
            return $this->stored->getSaslIdentity(
                $username,
                $mechanism,
            );
        }

        $identity = ($this->custom ?? $this->stored)->getSaslIdentity(
            $username,
            $mechanism,
        );

        // Only the stored entry may say who the manager is.
        return $identity !== null && $this->custom !== null && $this->elevation->isManager($identity->resolvedDn)
            ? null
            : $identity;
    }

    /**
     * @throws OperationException
     */
    private function refuseAuthenticatingTheManagerElsewhere(): never
    {
        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }
}
