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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads;

use Closure;

/**
 * Stands in for storage whose reads never see an earlier snapshot.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DirectReads implements CommittedReadsInterface
{
    public function committed(Closure $read): mixed
    {
        return $read();
    }
}
