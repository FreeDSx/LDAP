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

namespace FreeDSx\Ldap\Server\Config\Stored\Rule;

/**
 * The ways a stored rule says who it is for.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum RuleSubjectKind: string
{
    case Anyone = 'anyone';

    case Anonymous = 'anonymous';

    case Authenticated = 'authenticated';

    case Self = 'self';

    case Administrators = 'administrators';

    case Replicas = 'replicas';

    case User = 'user';

    case UserSubtree = 'userSubtree';

    case Group = 'group';

    case Node = 'node';
}
