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
     * @param non-empty-list<string> $passwords
     *
     * @throws InvalidArgumentException when the passwords are not a list of at least one non-empty string.
     */
    public function __construct(
        public array $passwords,
        public Dn $resolvedDn,
    ) {
        // Nothing enforces the documented type on an identity a custom authenticator builds.
        if (!self::isUsable($passwords)) {
            throw new InvalidArgumentException('A SASL identity needs a list of at least one non-empty stored password.');
        }
    }

    /**
     * The first stored password, the one shared secret a challenge-response mechanism keys on.
     */
    public function sharedSecret(): string
    {
        return $this->passwords[0];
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
