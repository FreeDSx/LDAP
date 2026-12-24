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

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use FreeDSx\Sasl\SaslPrep;
use SensitiveParameter;

use function base64_decode;
use function base64_encode;
use function crypt;
use function hash_equals;
use function md5;
use function password_hash;
use function password_verify;
use function preg_match;
use function random_bytes;
use function sha1;
use function sprintf;
use function str_contains;
use function str_replace;
use function strlen;
use function strtoupper;
use function substr;

/**
 * Encodes and verifies userPassword values; writes the configured scheme and reads {SHA}/{MD5}/{SMD5}/{CRYPT}.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordStorageService
{
    /**
     * The {SCHEME} prefix, its name made of RFC 3112 scheme characters in either case.
     */
    private const SCHEME_PREFIX = '/^\{([A-Za-z0-9.\/_-]+)\}/';

    /**
     * The most bytes of a password bcrypt reads.
     */
    private const BCRYPT_MAX_BYTES = 72;

    private const SCRAM_SALT_BYTES = 16;

    /**
     * Verified in place of a password SASLprep refuses, which then costs what a wrong password does.
     */
    private const SCRAM_STAND_IN = 'stand-in';

    public function __construct(
        private PasswordStorage $storage,
        private HashCostCeiling $ceiling,
        private EventLogger $eventLogger = new EventLogger(null),
    ) {}

    /**
     * Whether a value carries a {SCHEME} prefix, recognized or not, which makes it something other than cleartext.
     */
    public function hasScheme(string $value): bool
    {
        return $this->schemeOf($value) !== null;
    }

    /**
     * Encode a plaintext password under the configured scheme.
     */
    public function encode(
        #[SensitiveParameter]
        string $plain,
    ): string {
        return match ($this->storage->getScheme()) {
            PasswordStorageScheme::Clear => PasswordStorageScheme::Clear->value . $plain,
            PasswordStorageScheme::Ssha => $this->hashSsha($plain),
            PasswordStorageScheme::Bcrypt => self::hashWithPhpAlgo(
                $plain,
                PASSWORD_BCRYPT,
                PasswordStorageScheme::Bcrypt,
                ['cost' => $this->storage->getBcryptCost()],
            ),
            PasswordStorageScheme::Argon2 => self::hashWithPhpAlgo(
                $plain,
                PASSWORD_ARGON2ID,
                PasswordStorageScheme::Argon2,
                [
                    'memory_cost' => $this->storage->getArgon2Memory(),
                    'time_cost' => $this->storage->getArgon2Passes(),
                    'threads' => $this->storage->getArgon2Threads(),
                ],
            ),
            PasswordStorageScheme::ScramSha256 => $this->hashScram($plain),
        };
    }

    /**
     * A password or hash over the limits never matches, though it still costs a dummy verify.
     *
     * @param ?Dn $owner The entry holding the value, named when a hash over the limits is recorded.
     */
    public function verify(
        #[SensitiveParameter]
        string $plain,
        string $stored,
        ?Dn $owner = null,
    ): bool {
        // An empty value on either side is the absence of a credential, never a match for one.
        if ($plain === '' || $stored === '') {
            return false;
        }
        if (!$this->isWithinMaxLength($plain)) {
            $this->verifyDummy($plain);

            return false;
        }

        $scheme = $this->schemeOf($stored);

        if ($scheme === null) {
            return hash_equals(
                $stored,
                $plain,
            );
        }
        $verifier = $this->verifierFor($scheme);

        if ($verifier === null) {
            return false;
        }
        $encoded = self::encodedOf(
            $stored,
            $scheme,
        );

        if (!$this->ceiling->admits($scheme, $encoded)) {
            $this->recordOverLimits(
                $scheme,
                $owner,
            );
            $this->verifyDummy($plain);

            return false;
        }

        return $verifier(
            $plain,
            $encoded,
        );
    }

    /**
     * Refuses a stored value a bind could never verify, by its scheme, its hash's work or its cleartext length.
     *
     * @throws InvalidArgumentException
     */
    public function assertVerifiable(string $stored): void
    {
        $scheme = $this->schemeOf($stored);

        if ($scheme === null) {
            $this->assertCleartextVerifiable($stored);

            return;
        }
        if ($this->verifierFor($scheme) === null) {
            throw new InvalidArgumentException(sprintf(
                'The "{%s}" password scheme is not supported.',
                $scheme,
            ));
        }
        if ($this->isWithinLimits($stored)) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The "{%s}" password hash asks for more work than the configured limits allow.',
            $scheme,
        ));
    }

    /**
     * Whether a password is short enough to be verified, which a new cleartext password must be to stay usable.
     */
    public function isWithinMaxLength(
        #[SensitiveParameter]
        string $plain,
    ): bool {
        return $this->ceiling->admitsPassword($plain);
    }

    /**
     * Whether the configured scheme can hash the password in full, which bcrypt and SCRAM cannot always do.
     */
    public function isHashable(
        #[SensitiveParameter]
        string $plain,
    ): bool {
        return match ($this->storage->getScheme()) {
            PasswordStorageScheme::Bcrypt => self::isBcryptHashable($plain),
            PasswordStorageScheme::ScramSha256 => self::isPreparable($plain),
            default => true,
        };
    }

    /**
     * Whether a value asks for no more work than the limits allow; cleartext and unrecognized schemes always do.
     */
    public function isWithinLimits(string $stored): bool
    {
        $scheme = $this->schemeOf($stored);

        return $scheme === null || $this->ceiling->admits(
            $scheme,
            self::encodedOf(
                $stored,
                $scheme,
            ),
        );
    }

    /**
     * Stands in for a skipped comparison, hashing costing the same as verifying under every supported scheme.
     */
    public function verifyDummy(
        #[SensitiveParameter]
        string $plain,
    ): void {
        $this->encode($this->encodableStandIn($plain));
    }

    /**
     * The plaintext a reversible value yields, or null for a one-way hash no mechanism can key on.
     */
    public function recover(string $stored): ?string
    {
        $scheme = $this->schemeOf($stored);

        if ($scheme === null) {
            return $stored;
        }

        return match ('{' . $scheme . '}') {
            PasswordStorageScheme::Clear->value, '{CLEARTEXT}' => self::encodedOf(
                $stored,
                $scheme,
            ),
            default => null,
        };
    }

    /**
     * Whether SASLprep accepts the password and leaves something to derive a SCRAM key from.
     */
    public static function isPreparable(
        #[SensitiveParameter]
        string $plain,
    ): bool {
        try {
            return SaslPrep::prepare($plain) !== '';
        } catch (SaslException) {
            return false;
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertCleartextVerifiable(
        #[SensitiveParameter]
        string $stored,
    ): void {
        if ($this->isWithinMaxLength($stored)) {
            return;
        }

        throw new InvalidArgumentException('A cleartext password is longer than the configured hash limits allow.');
    }

    /**
     * Names the entry and the scheme, never the value.
     */
    private function recordOverLimits(
        string $scheme,
        ?Dn $owner,
    ): void {
        $context = [EventContext::SCHEME => $scheme];

        if ($owner !== null) {
            $context[EventContext::TARGET] = [EventContext::DN => $owner->toString()];
        }

        $this->eventLogger->record(
            ServerEvent::PasswordHashOverLimits,
            $context,
        );
    }

    /**
     * The value after its {SCHEME} prefix.
     */
    private static function encodedOf(
        string $stored,
        string $scheme,
    ): string {
        return substr(
            $stored,
            strlen($scheme) + 2,
        );
    }

    /**
     * The upper-cased scheme a value's {SCHEME} prefix names, or null for a value without one.
     */
    private function schemeOf(string $value): ?string
    {
        $matched = preg_match(
            self::SCHEME_PREFIX,
            $value,
            $matches,
        );

        return $matched === 1
            ? strtoupper($matches[1])
            : null;
    }

    /**
     * The comparison for a scheme, or null for a scheme this service cannot verify.
     *
     * @return (Closure(string, string): bool)|null
     */
    private function verifierFor(string $scheme): ?Closure
    {
        return match ('{' . $scheme . '}') {
            PasswordStorageScheme::Clear->value, '{CLEARTEXT}' => $this->verifyClear(...),
            PasswordStorageScheme::Ssha->value => $this->verifySsha(...),
            PasswordStorageScheme::Bcrypt->value, '{CRYPT}' => $this->verifyCrypt(...),
            PasswordStorageScheme::Argon2->value => password_verify(...),
            PasswordStorageScheme::ScramSha256->value => $this->verifyScram(...),
            '{SHA}' => $this->verifySha(...),
            '{MD5}' => $this->verifyMd5(...),
            '{SMD5}' => $this->verifySmd5(...),
            default => null,
        };
    }

    /**
     * A cleartext value matches when its stored plaintext equals the presented one.
     */
    private function verifyClear(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        return hash_equals(
            $encoded,
            $plain,
        );
    }

    /**
     * A password holding a NUL byte never matches, as crypt() would stop reading at it, though it still costs a verify.
     */
    private function verifyCrypt(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        $matches = hash_equals(
            $encoded,
            crypt(
                self::withoutNul($plain),
                $encoded,
            ),
        );

        return $matches && !str_contains(
            $plain,
            "\0",
        );
    }

    /**
     * The password with each NUL byte swapped for another, which crypt() reads in full at the same cost.
     */
    private static function withoutNul(
        #[SensitiveParameter]
        string $plain,
    ): string {
        return str_replace(
            "\0",
            "\1",
            $plain,
        );
    }

    private function encodableStandIn(
        #[SensitiveParameter]
        string $plain,
    ): string {
        if ($this->storage->getScheme() === PasswordStorageScheme::ScramSha256 && !self::isPreparable($plain)) {
            return self::SCRAM_STAND_IN;
        }

        return self::withoutNul($plain);
    }

    private function verifyScram(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        $preparable = self::isPreparable($plain);
        $matches = ScramCredential::fromString($encoded)->isPassword($preparable ? $plain : self::SCRAM_STAND_IN);

        return $preparable && $matches;
    }

    private function hashScram(
        #[SensitiveParameter]
        string $plain,
    ): string {
        $credential = ScramCredential::derive(
            HashAlgorithm::SHA256,
            $plain,
            random_bytes(self::SCRAM_SALT_BYTES),
            $this->storage->getScramIterations(),
        );

        return PasswordStorageScheme::ScramSha256->value . $credential->toString();
    }

    private static function isBcryptHashable(
        #[SensitiveParameter]
        string $plain,
    ): bool {
        return strlen($plain) <= self::BCRYPT_MAX_BYTES
            && !str_contains(
                $plain,
                "\0",
            );
    }

    private function hashSsha(
        #[SensitiveParameter]
        string $plain,
    ): string {
        $salt = random_bytes(8);

        return PasswordStorageScheme::Ssha->value
            . base64_encode(sha1($plain . $salt, true) . $salt);
    }

    /**
     * @param array<string, int> $options
     */
    private static function hashWithPhpAlgo(
        #[SensitiveParameter]
        string $plain,
        string $algo,
        PasswordStorageScheme $scheme,
        array $options,
    ): string {
        $hash = password_hash(
            $plain,
            $algo,
            $options,
        );

        return $scheme->value . $hash;
    }

    private function verifySha(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        return hash_equals(
            $encoded,
            base64_encode(sha1($plain, true)),
        );
    }

    private function verifySsha(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        $decoded = base64_decode($encoded);
        $salt = substr($decoded, 20);

        return hash_equals(
            substr($decoded, 0, 20),
            sha1($plain . $salt, true),
        );
    }

    private function verifyMd5(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        return hash_equals(
            $encoded,
            base64_encode(md5($plain, true)),
        );
    }

    private function verifySmd5(
        #[SensitiveParameter]
        string $plain,
        string $encoded,
    ): bool {
        $decoded = base64_decode($encoded);
        $salt = substr($decoded, 16);

        return hash_equals(
            substr($decoded, 0, 16),
            md5($plain . $salt, true),
        );
    }
}
