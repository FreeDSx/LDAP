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
 * Runs a read that must see what is committed now, even where the caller's own reads see an earlier snapshot.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface CommittedReadsInterface
{
    /**
     * @template TResult
     * @param Closure(): TResult $read
     * @return TResult
     */
    public function committed(Closure $read): mixed;
}
