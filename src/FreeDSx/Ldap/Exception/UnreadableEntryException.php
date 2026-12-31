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

namespace FreeDSx\Ldap\Exception;

use FreeDSx\Ldap\Entry\Dn;

use function sprintf;

/**
 * A rule or schema of the shared configuration that the server cannot use.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class UnreadableEntryException extends InvalidArgumentException
{
    public function __construct(
        public readonly Dn $dn,
        InvalidArgumentException $previous,
    ) {
        parent::__construct(
            sprintf(
                'The entry "%s" cannot be used: %s',
                $dn->toString(),
                $previous->getMessage(),
            ),
            previous: $previous,
        );
    }
}
