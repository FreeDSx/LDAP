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
 * Leaves every statement to run through.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoStatementPause implements StatementPauseInterface
{
    public function starting(
        PDO $pdo,
        PdoTxState $transaction,
    ): void {}

    public function before(string $conditions): string
    {
        return $conditions;
    }
}
