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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Read;

/**
 * Decides whether a journal read may go on, checked before each record it reads.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ChangeReadGuardInterface
{
    /**
     * Throws to stop the read before the next record, whether or not that record is in scope.
     */
    public function beforeRecord(): void;
}
