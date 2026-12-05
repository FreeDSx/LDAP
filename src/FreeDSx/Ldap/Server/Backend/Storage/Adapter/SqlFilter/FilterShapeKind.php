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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter;

/**
 * What one node of a filter's shape stands for.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum FilterShapeKind
{
    /**
     * A single item, whose matching rows storage counts where it can.
     */
    case Leaf;

    /**
     * A part that matches no entry.
     */
    case Nothing;

    /**
     * A condition checked on each row, reading no set however many entries it matches.
     */
    case Check;

    case All;

    case Any;

    case Not;
}
