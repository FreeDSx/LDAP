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

use SensitiveParameter;

use function base64_decode;
use function in_array;
use function password_get_info;
use function preg_match;
use function strlen;
use function strtoupper;

/**
 * Tells a well-formed salted hash from a cleartext, unsalted, truncating or malformed userPassword value.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StrongPasswordHash
{
    private const SCHEMED = '/^\{([A-Za-z0-9.\/_-]+)\}(.*)$/s';

    private const BCRYPT = '/^\$2[aby]\$\d{2}\$[.\/A-Za-z0-9]{53}$/';

    private const SHA2_CRYPT = '/^\$[56]\$(rounds=\d+\$)?[.\/A-Za-z0-9]{1,16}\$([.\/A-Za-z0-9]{43}){1,2}$/';

    private const ARGON2_ALGORITHMS = [
        'argon2i',
        'argon2id',
    ];

    /**
     * The bytes of a SHA-1 digest, which a salted one follows with at least one byte of salt.
     */
    private const SHA1_LENGTH = 20;

    public static function matches(
        #[SensitiveParameter]
        string $password,
    ): bool {
        $matched = preg_match(
            self::SCHEMED,
            $password,
            $matches,
        );
        if ($matched !== 1) {
            return false;
        }
        $hash = $matches[2];

        return match (strtoupper($matches[1])) {
            'ARGON2' => in_array(
                password_get_info($hash)['algo'],
                self::ARGON2_ALGORITHMS,
                true,
            ),
            'BCRYPT' => self::hasForm(
                self::BCRYPT,
                $hash,
            ),
            'SSHA' => self::isSaltedSha1($hash),
            'CRYPT' => self::isStrongCrypt($hash),
            default => false,
        };
    }

    private static function isStrongCrypt(string $hash): bool
    {
        return self::hasForm(
            self::BCRYPT,
            $hash,
        ) || self::hasForm(
            self::SHA2_CRYPT,
            $hash,
        );
    }

    private static function hasForm(
        string $pattern,
        string $hash,
    ): bool {
        return preg_match(
            $pattern,
            $hash,
        ) === 1;
    }

    private static function isSaltedSha1(string $encoded): bool
    {
        $decoded = base64_decode(
            $encoded,
            true,
        );

        return $decoded !== false && strlen($decoded) > self::SHA1_LENGTH;
    }
}
