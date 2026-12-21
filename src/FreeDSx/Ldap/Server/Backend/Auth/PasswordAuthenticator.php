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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;
use Throwable;

/**
 * Resolves the bind name to an Entry and verifies its userPassword through the password hash service.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PasswordAuthenticator implements PasswordAuthenticatableInterface
{
    public function __construct(
        private BindNameResolverInterface $resolver,
        private ReadBackendInterface $backend,
        private PasswordStorageService $passwordStorage,
    ) {}

    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        try {
            $entry = $this->resolver->resolve(
                $name,
                $this->backend,
            );
        } catch (AmbiguousBindNameException $ambiguous) {
            $this->denyUncomparedCredentials(
                $password,
                $ambiguous,
            );
        }

        if ($entry === null) {
            $this->denyUncomparedCredentials($password);
        }

        $credentials = $this->storedCredentials($entry);
        if ($credentials === []) {
            $this->denyUncomparedCredentials($password);
        }

        foreach ($credentials as $stored) {
            if ($this->passwordStorage->verify($password, $stored, $entry->getDn())) {
                return new BindToken(
                    AuthzId::fromDn($entry->getDn()),
                    $name,
                );
            }
        }

        $this->denyCredentials();
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        try {
            $entry = $this->resolver->resolve(
                $username,
                $this->backend,
            );
        } catch (AmbiguousBindNameException) {
            return null;
        }

        if ($entry === null) {
            return null;
        }

        $credentials = $this->storedCredentials($entry);
        if ($credentials === []) {
            return null;
        }

        // PLAIN verifies the presented password against the stored value under its own scheme.
        if ($mechanism === MechanismName::PLAIN) {
            return new SaslIdentity(
                $credentials,
                $entry->getDn(),
            );
        }

        // SCRAM can verify against a stored verifier, which has no plaintext to recover.
        if ($mechanism->isScram()) {
            return new SaslIdentity(
                $credentials,
                $entry->getDn(),
                $this->recoveredSecret($credentials[0]),
            );
        }

        return $this->challengeResponseIdentity(
            $credentials,
            $entry->getDn(),
        );
    }

    /**
     * A mechanism keying on the secret directly needs recoverable plaintext; a one-way hash cannot stand in.
     *
     * @param non-empty-list<string> $credentials
     */
    private function challengeResponseIdentity(
        array $credentials,
        Dn $dn,
    ): ?SaslIdentity {
        $secret = $this->recoveredSecret($credentials[0]);

        if ($secret === null) {
            return null;
        }

        return new SaslIdentity(
            $credentials,
            $dn,
            $secret,
        );
    }

    private function recoveredSecret(string $stored): ?string
    {
        $secret = $this->passwordStorage->recover($stored);

        return $secret === '' ? null : $secret;
    }

    /**
     * Stored values usable as a credential. An empty value is the absence of one, not a secret to match or key on.
     *
     * @return list<string>
     */
    private function storedCredentials(Entry $entry): array
    {
        // A value under an option such as userPassword;x is a different attribute description, never a credential.
        return array_values(array_filter(
            $entry->get(
                'userPassword',
                true,
            )?->getValues() ?? [],
            static fn(string $value): bool => $value !== '',
        ));
    }

    /**
     * Refuses a bind that reached no stored value, at the cost of one that did.
     */
    private function denyUncomparedCredentials(
        #[SensitiveParameter]
        string $password,
        ?Throwable $cause = null,
    ): never {
        $this->passwordStorage->verifyDummy($password);
        $this->denyCredentials($cause);
    }

    private function denyCredentials(?Throwable $cause = null): never
    {
        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
            $cause,
        );
    }
}
