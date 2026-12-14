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

namespace FreeDSx\Ldap\Server\Logging;

/**
 * Why a replica could not adopt a section of the shared configuration.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum SharedConfigNotAdoptedReason: string
{
    /**
     * The replica holds no copy of the section, as before its first sync of the shared configuration.
     */
    case Missing = 'missing';

    /**
     * The section holds a value this replica does not accept.
     */
    case Invalid = 'invalid';
}
