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
 * Why a server could not adopt part of the shared configuration.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum SharedConfigNotAdoptedReason: string
{
    /**
     * A refresh has yet to complete the copy.
     */
    case Incomplete = 'incomplete';

    /**
     * The provider sent no copy of the section.
     */
    case Missing = 'missing';

    /**
     * The section or access rule holds something this server does not accept.
     */
    case Invalid = 'invalid';

    /**
     * The access rule is an allow this server does not accept and leaves out.
     */
    case Skipped = 'skipped';
}
