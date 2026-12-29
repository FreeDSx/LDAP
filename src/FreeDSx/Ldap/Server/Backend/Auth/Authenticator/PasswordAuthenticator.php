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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;
use Throwable;

/**
 * Resolves the bind name to an Entry and verifies its userPassword through the password hash service.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PasswordAuthenticator implements EntryAuthenticatorInterface
{
    public function __construct(
        private BindNameResolverInterface $resolver,
        private ReadBackendInterface $backend,
        private PasswordStorageService $passwordStorage,
        private PasswordStorageSelector $storageSelector,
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
                $this->passwordStorage,
                $password,
                $ambiguous,
            );
        }
        if ($entry === null) {
            $this->denyUncomparedCredentials(
                $this->passwordStorage,
                $password,
            );
        }

        return $this->authenticateEntry(
            $name,
            $password,
            $entry,
        );
    }

    public function authenticateEntry(
        string $name,
        #[SensitiveParameter]
        string $password,
        ?Entry $entry,
    ): AuthenticatedTokenInterface {
        // The caller stands in for the check under the policy covering the name.
        if ($entry === null) {
            $this->denyCredentials();
        }

        $credentials = $this->storedCredentials($entry);
        if ($credentials === []) {
            $this->denyUncomparedCredentials(
                $this->storageSelector->serviceFor($entry),
                $password,
            );
        }

        foreach ($credentials as $stored) {
            if ($this->passwordStorage->verify($password, $stored, $entry->getDn())) {
                return $this->tokenFor(
                    $name,
                    $entry,
                );
            }
        }

        $this->denyCredentials();
    }

    public function verifyDummy(
        #[SensitiveParameter]
        string $password,
        ?PasswordPolicy $policy,
    ): void {
        $this->storageSelector
            ->serviceForPolicy($policy)
            ->verifyDummy($password);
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

    private function tokenFor(
        string $name,
        Entry $entry,
    ): BindToken {
        $token = new BindToken(
            AuthzId::fromDn($entry->getDn()),
            $name,
        );
        $uuid = $entry->getUuid();

        // An empty pin would mean no entry holds the DN.
        if ($uuid !== null) {
            $token->pinToEntry(new EntryPin($uuid));
        }

        return $token;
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
        PasswordStorageService $standIn,
        #[SensitiveParameter]
        string $password,
        ?Throwable $cause = null,
    ): never {
        $standIn->verifyDummy($password);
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
