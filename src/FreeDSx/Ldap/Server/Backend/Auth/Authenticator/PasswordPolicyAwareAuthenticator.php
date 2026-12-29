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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

/**
 * Decorates an authenticator to enforce draft-behera password policy on the simple-bind path.
 */
final readonly class PasswordPolicyAwareAuthenticator implements PasswordAuthenticatableInterface
{
    public function __construct(
        private EntryAuthenticatorInterface $decoratedAuthenticator,
        private BindNameResolverInterface $nameResolver,
        private ReadBackendInterface $backend,
        private PasswordPolicyResolver $policyResolver,
        private PasswordPolicyBindGuard $guard,
        private CredentialPolicyGateInterface $credentialPolicy,
    ) {}

    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        try {
            $entry = $this->nameResolver->resolve(
                $name,
                $this->backend,
            );
        } catch (AmbiguousBindNameException $ambiguous) {
            $this->refuseAmbiguousName(
                $name,
                $password,
                $ambiguous,
            );
        }
        if ($entry === null) {
            try {
                $token = $this->decoratedAuthenticator->authenticateEntry(
                    $name,
                    $password,
                    null,
                );

                // An authenticator of its own may admit a name the resolver refused.
                if ($this->credentialPolicy->refuses($token->getResolvedDn())) {
                    $this->refuseAsUnknown();
                }

                return $token;
            } catch (OperationException $cause) {
                if ($cause->getCode() === ResultCode::INVALID_CREDENTIALS) {
                    $this->spendCostOfWrongPassword(
                        $name,
                        $password,
                    );
                }

                throw $cause;
            }
        }

        try {
            $policy = $this->policyResolver->resolveFor($entry);
        } catch (UnreadablePasswordPolicyException $cause) {
            $this->refuseUnderUnreadablePolicy(
                $name,
                $password,
                $entry,
                $cause,
            );
        }
        if ($policy === null) {
            return $this->authenticateUngoverned(
                $name,
                $password,
                $entry,
            );
        }

        $attempt = new PasswordBindAttempt(
            name: $name,
            dn: $entry->getDn(),
            uuid: $entry->getUuidOrFail(),
            state: UserPasswordState::fromEntry($entry),
            policy: $policy,
        );

        // Checking the lock only after the password keeps a refused account as costly to answer as a wrong password.
        try {
            $token = $this->decoratedAuthenticator->authenticateEntry(
                $name,
                $password,
                $entry,
            );
        } catch (OperationException $cause) {
            $this->guard->preBind($attempt);
            if ($cause->getCode() === ResultCode::INVALID_CREDENTIALS) {
                $this->guard->recordFailure($attempt);
            }

            throw $cause;
        }

        // Decided before the success is recorded, which a refused account must never leave behind.
        $token = $this->admitted(
            $name,
            $token,
        );
        $this->guard->preBind($attempt);
        $this->guard->recordSuccess($attempt);

        if ($attempt->state->change->mustChangeUnder($policy)) {
            $token->markMustChangePassword();
        }

        return $token;
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        return $this->decoratedAuthenticator->getSaslIdentity(
            $username,
            $mechanism,
        );
    }

    /**
     * Refuses an account no policy governs where its own entry disables it, answering alike for any password.
     *
     * @throws OperationException
     */
    private function authenticateUngoverned(
        string $name,
        #[SensitiveParameter]
        string $password,
        Entry $entry,
    ): AuthenticatedTokenInterface {
        try {
            $token = $this->decoratedAuthenticator->authenticateEntry(
                $name,
                $password,
                $entry,
            );
        } catch (OperationException $cause) {
            $this->guard->preBindUngoverned(
                $name,
                $entry,
            );

            throw $cause;
        }

        $token = $this->admitted(
            $name,
            $token,
        );
        $this->guard->preBindUngoverned(
            $name,
            $entry,
        );

        return $token;
    }

    /**
     * Refuses a token the credential policy refuses as a name that does not exist would be.
     *
     * @throws OperationException
     */
    private function admitted(
        string $name,
        AuthenticatedTokenInterface $token,
    ): AuthenticatedTokenInterface {
        if (!$this->credentialPolicy->refuses($token->getResolvedDn())) {
            return $token;
        }

        $this->guard->delayUnknownIdentity($this->policyResolver->resolveForUnknownName($name));
        $this->refuseAsUnknown();
    }

    /**
     * Carries no cause, as a logged cause would tell the refusal apart from an unknown name.
     *
     * @throws OperationException
     */
    private function refuseAsUnknown(): never
    {
        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    /**
     * Refuses a name no single policy governs, at the cost of a name that does not exist.
     *
     * @throws OperationException
     */
    private function refuseAmbiguousName(
        string $name,
        #[SensitiveParameter]
        string $password,
        AmbiguousBindNameException $ambiguous,
    ): never {
        try {
            $this->decoratedAuthenticator->authenticateEntry(
                $name,
                $password,
                null,
            );
        } catch (OperationException) {
            // The answer is the same whatever the password.
        }

        $this->spendCostOfWrongPassword(
            $name,
            $password,
        );

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
            $ambiguous,
        );
    }

    /**
     * Hides whether the name exists by taking as long as refusing a wrong password does.
     *
     * @throws OperationException
     */
    private function spendCostOfWrongPassword(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): void {
        $policy = $this->policyResolver->resolveForUnknownName($name);

        $this->decoratedAuthenticator->verifyDummy(
            $password,
            $policy,
        );
        $this->guard->delayUnknownIdentity($policy);
    }

    /**
     * Checks the password anyway, keeping the refusal as costly as a wrong password.
     *
     * @throws OperationException
     */
    private function refuseUnderUnreadablePolicy(
        string $name,
        #[SensitiveParameter]
        string $password,
        Entry $entry,
        UnreadablePasswordPolicyException $cause,
    ): never {
        try {
            $this->decoratedAuthenticator->authenticateEntry(
                $name,
                $password,
                $entry,
            );
        } catch (OperationException) {
            // The answer is the same whatever the password.
        }

        $this->guard->refuseUnreadablePolicy(
            $name,
            $entry->getDn(),
            $cause,
            $this->policyResolver->resolveDefault(),
        );
    }
}
