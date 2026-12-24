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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl\Scram;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\Matching\StringPrep;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use SensitiveParameter;

use function bin2hex;
use function hash_hmac;
use function random_bytes;
use function stripos;
use function strlen;
use function substr;

/**
 * Picks the credential a SCRAM exchange is answered with, at the same cost for every name.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ScramCredentialChooser
{
    private const MOCK_SALT_BYTES = 16;

    private const STAND_IN_BYTES = 16;

    /**
     * @param positive-int $iterations
     */
    public function __construct(
        private ScramMockSecretInterface $mockSecret,
        private PasswordStorageService $passwordStorage,
        private int $iterations,
        private StringPrep $namePrep = new StringPrep(foldCase: true),
    ) {}

    /**
     * @throws OperationException when the server does not hold the mock secret yet
     */
    public function choose(
        string $username,
        MechanismName $mechanism,
        ?SaslIdentity $identity,
    ): ScramChoice {
        $algorithm = $mechanism->hashAlgorithm() ?? HashAlgorithm::SHA256;
        $salt = $this->mockSalt(
            $username,
            $mechanism,
        );

        if ($identity === null) {
            return $this->mock(
                $algorithm,
                $salt,
            );
        }

        foreach ($identity->passwords as $stored) {
            $verifier = $this->verifierIn(
                $stored,
                $algorithm,
            );

            if ($verifier !== null) {
                $this->deriveStandIn($verifier);

                return ScramChoice::of(
                    $verifier,
                    $identity,
                    $stored,
                );
            }
        }

        return $this->fromCleartext(
            $identity,
            $algorithm,
            $salt,
        );
    }

    private function fromCleartext(
        SaslIdentity $identity,
        HashAlgorithm $algorithm,
        string $salt,
    ): ScramChoice {
        $secret = $identity->sharedSecret();

        if ($this->passwordStorage->hasScheme($secret) || !PasswordStorageService::isPreparable($secret)) {
            return $this->mock(
                $algorithm,
                $salt,
            );
        }

        return ScramChoice::of(
            ScramCredential::derive(
                $algorithm,
                $secret,
                $salt,
                $this->iterations,
            ),
            $identity,
            $secret,
        );
    }

    private function verifierIn(
        #[SensitiveParameter]
        string $stored,
        HashAlgorithm $algorithm,
    ): ?ScramCredential {
        $prefix = PasswordStorageScheme::ScramSha256->value;
        $prefixed = $stored;
        if (stripos($stored, $prefix) !== 0) {
            $prefixed = $prefix . $stored;
        }

        if ($algorithm !== HashAlgorithm::SHA256 || !$this->passwordStorage->isWithinLimits($prefixed)) {
            return null;
        }

        try {
            return ScramCredential::fromString(substr(
                $prefixed,
                strlen($prefix),
            ));
        } catch (SaslException) {
            return null;
        }
    }

    private function mock(
        HashAlgorithm $algorithm,
        string $salt,
    ): ScramChoice {
        return ScramChoice::mock(ScramCredential::derive(
            $algorithm,
            bin2hex(random_bytes(self::STAND_IN_BYTES)),
            $salt,
            $this->iterations,
        ));
    }

    private function deriveStandIn(ScramCredential $verifier): void
    {
        ScramCredential::derive(
            $verifier->getAlgorithm(),
            bin2hex(random_bytes(self::STAND_IN_BYTES)),
            $verifier->getSalt(),
            $verifier->getIterations(),
        );
    }

    private function mockSalt(
        string $username,
        MechanismName $mechanism,
    ): string {
        return substr(
            hash_hmac(
                'sha256',
                $mechanism->value . "\0" . $this->saltKeyOf($username),
                $this->mockSecret->secret(),
                true,
            ),
            0,
            self::MOCK_SALT_BYTES,
        );
    }

    private function saltKeyOf(string $username): string
    {
        if (Dn::isValid($username)) {
            return Dn::normalized($username);
        }

        return $this->namePrep->prepareForEquality($username);
    }
}
