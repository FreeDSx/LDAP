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

namespace FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage;

use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use SensitiveParameter;

use function preg_match;
use function strtoupper;

/**
 * Decides whether a hash is well formed and costly enough to hold the password of the manager or a node.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CredentialHashFloor
{
    private const SCHEMED = '/^\{([A-Za-z0-9.\/_-]+)\}(.*)$/s';

    private const SCRAM_SHA256 = 'SCRAM-SHA-256';

    /**
     * A bcrypt hash: its variant, its two-digit cost, then its salt and digest.
     */
    private const BCRYPT = '/^\$2[aby]\$(\d{2})\$[.\/A-Za-z0-9]{53}$/D';

    /**
     * A SHA-256 crypt hash, its round count spelled in plain digits when it names one.
     */
    private const SHA256_CRYPT = '/^\$5\$(?:rounds=([1-9]\d*)\$)?[.\/A-Za-z0-9]{1,16}\$[.\/A-Za-z0-9]{43}$/D';

    /**
     * A SHA-512 crypt hash, its round count spelled in plain digits when it names one.
     */
    private const SHA512_CRYPT = '/^\$6\$(?:rounds=([1-9]\d*)\$)?[.\/A-Za-z0-9]{1,16}\$[.\/A-Za-z0-9]{86}$/D';

    /**
     * A version 19 argon2id hash: memory in KiB, passes, threads, a salt of 8 bytes or more and a 32-byte tag.
     */
    private const ARGON2ID = '/^\$argon2id\$v=19\$m=([1-9]\d*),t=([1-9]\d*),p=[1-9]\d*'
        . '\$[A-Za-z0-9+\/]{11,}\$[A-Za-z0-9+\/]{43}$/D';

    /**
     * The rounds a SHA crypt hash runs when it names none.
     */
    private const SHA_CRYPT_DEFAULT_ROUNDS = 5000;

    public function __construct(private PasswordHashLimits $limits) {}

    public function meets(
        #[SensitiveParameter]
        string $password,
    ): bool {
        if (preg_match(self::SCHEMED, $password, $matches) !== 1) {
            return false;
        }
        $hash = $matches[2];

        return match (strtoupper($matches[1])) {
            'ARGON2' => $this->meetsArgon2($hash),
            'BCRYPT' => $this->meetsBcrypt($hash),
            'CRYPT' => $this->meetsBcrypt($hash) || $this->meetsShaCrypt($hash),
            default => false,
        };
    }

    /**
     * Whether a node may hold the password: one that meets the floor, or a SCRAM-SHA-256 verifier.
     */
    public function meetsForNode(
        #[SensitiveParameter]
        string $password,
    ): bool {
        return $this->meets($password) || self::meetsScram($password);
    }

    /**
     * Whether the hashes a storage writes meet the floor, letting a cleartext password it hashes hold a credential.
     */
    public function admitsStorage(PasswordStorage $storage): bool
    {
        return match ($storage->getScheme()) {
            PasswordStorageScheme::Argon2 => $this->meetsArgon2Cost(
                $storage->getArgon2Memory(),
                $storage->getArgon2Passes(),
            ),
            PasswordStorageScheme::Bcrypt => $storage->getBcryptCost() >= $this->limits->getMinBcryptCost(),
            default => false,
        };
    }

    private static function meetsScram(
        #[SensitiveParameter]
        string $password,
    ): bool {
        $verifier = self::hashUnder(
            self::SCRAM_SHA256,
            $password,
        );

        if ($verifier === null) {
            return false;
        }

        try {
            $credential = ScramCredential::fromString($verifier);
        } catch (SaslException) {
            return false;
        }

        return $credential->getAlgorithm() === HashAlgorithm::SHA256
            && $credential->getIterations() >= HashCostCeiling::SCRAM_MIN_ITERATIONS;
    }

    private static function hashUnder(
        string $scheme,
        #[SensitiveParameter]
        string $password,
    ): ?string {
        if (preg_match(self::SCHEMED, $password, $matches) !== 1 || strtoupper($matches[1]) !== $scheme) {
            return null;
        }

        return $matches[2];
    }

    private function meetsArgon2(string $hash): bool
    {
        if (preg_match(self::ARGON2ID, $hash, $matches) !== 1) {
            return false;
        }

        return $this->meetsArgon2Cost(
            (int) $matches[1],
            (int) $matches[2],
        );
    }

    private function meetsArgon2Cost(
        int $memory,
        int $passes,
    ): bool {
        return $memory >= $this->limits->getMinArgon2Memory()
            && $memory * $passes >= $this->limits->getMinArgon2MemoryPasses();
    }

    private function meetsBcrypt(string $hash): bool
    {
        if (preg_match(self::BCRYPT, $hash, $matches) !== 1) {
            return false;
        }

        return (int) $matches[1] >= $this->limits->getMinBcryptCost();
    }

    private function meetsShaCrypt(string $hash): bool
    {
        foreach ([self::SHA256_CRYPT, self::SHA512_CRYPT] as $pattern) {
            if (preg_match($pattern, $hash, $matches) !== 1) {
                continue;
            }
            $named = $matches[1] ?? '';
            $rounds = $named === '' ? self::SHA_CRYPT_DEFAULT_ROUNDS : (int) $named;

            return $rounds >= $this->limits->getMinShaCryptRounds();
        }

        return false;
    }
}
