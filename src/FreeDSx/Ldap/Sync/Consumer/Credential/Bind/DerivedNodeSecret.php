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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Bind;

use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeSecret;
use SensitiveParameter;

use function bin2hex;
use function hash_hkdf;
use function intdiv;

/**
 * Derives a replica's password with HKDF (RFC 5869), which neither its configuration nor its database reveals alone.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DerivedNodeSecret
{
    /**
     * Any change to this, or to the formula, locks out every replica that has changed its password.
     */
    private const LABEL = 'freeDSx node secret v1';

    public static function from(
        #[SensitiveParameter]
        string $configured,
        #[SensitiveParameter]
        string $nonce,
    ): string {
        return bin2hex(hash_hkdf(
            'sha256',
            $configured,
            intdiv(
                NodeSecret::GENERATED_LENGTH,
                2,
            ),
            self::LABEL,
            $nonce,
        ));
    }
}
