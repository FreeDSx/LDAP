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
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use SensitiveParameter;

use function array_is_list;
use function is_string;

/**
 * Carries the resolved directory DN and every usable stored password.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SaslIdentity
{
    /**
     * The recovered plaintext a challenge-response mechanism keys on, defaulting to the first stored password.
     */
    private string $sharedSecret;

    /**
     * @param non-empty-list<string> $passwords
     * @param ?string $sharedSecret The recovered plaintext secret, when the stored value is not itself cleartext.
     *
     * @throws InvalidArgumentException when the passwords are not a list of at least one non-empty string.
     */
    public function __construct(
        #[SensitiveParameter]
        public array $passwords,
        public Dn $resolvedDn,
        #[SensitiveParameter]
        ?string $sharedSecret = null,
    ) {
        // Nothing enforces the documented type on an identity a custom authenticator builds.
        if (!self::isUsable($passwords)) {
            throw new InvalidArgumentException('A SASL identity needs a list of at least one non-empty stored password.');
        }

        $this->sharedSecret = $sharedSecret ?? $this->passwords[0];
    }

    /**
     * The shared secret a challenge-response mechanism keys on, as recoverable plaintext.
     */
    public function sharedSecret(): string
    {
        return $this->sharedSecret;
    }

    /**
     * @param array<mixed> $passwords
     */
    private static function isUsable(array $passwords): bool
    {
        if ($passwords === [] || !array_is_list($passwords)) {
            return false;
        }

        foreach ($passwords as $password) {
            if (!is_string($password) || $password === '') {
                return false;
            }
        }

        return true;
    }
}
