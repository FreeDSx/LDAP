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

namespace FreeDSx\Ldap\Server\Vlv;

/**
 * How a VLV target is placed, from what storage counts or only by walking the list.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum TargetPlacement
{
    /**
     * By its offset in the counted list.
     */
    case ByOffset;

    /**
     * At the first entry, or past the last in reverse order, for a typedown key that reads as absent everywhere.
     */
    case AtEdge;

    /**
     * After the entries storage orders ahead of the typedown assertion.
     */
    case AfterAhead;

    /**
     * Only by walking the list the identity can see.
     */
    case ByWalking;
}
