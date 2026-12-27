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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use PDO;

/**
 * Lets the other clients of a process run during a statement that reads many rows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface StatementPauseInterface
{
    /**
     * Readies a connection for the statement about to be prepared and run on it.
     */
    public function starting(
        PDO $pdo,
        PdoTxState $transaction,
    ): void;

    /**
     * The conditions of a WHERE clause, with the pause ahead of them to reach the rows they refuse.
     */
    public function before(string $conditions): string;
}
