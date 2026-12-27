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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\YieldingSleeperInterface;

use function defined;

/**
 * Chooses how the database pauses for the other clients, given what it and the sleeper allow.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PdoPauseFactory
{
    public function __construct(
        private PdoConfig $config,
        private PdoErrorFactory $errors,
        private SleeperInterface $sleeper,
    ) {}

    public function transactions(PdoTransactionDialectInterface $dialect): PdoTransactionDialectInterface
    {
        if (!$this->canPause()) {
            return $dialect;
        }

        return new PausingSqliteTransactions(
            $dialect,
            $this->errors,
            $this->sleeper,
            $this->config->getSqliteBusyTimeout(),
        );
    }

    public function statements(): StatementPauseInterface
    {
        // Swoole's own SQLite driver cannot call back into PHP.
        return $this->canPause() && !defined('SWOOLE_HOOK_PDO_SQLITE')
            ? new SqliteStatementPause($this->sleeper)
            : new NoStatementPause();
    }

    /**
     * @phpstan-assert-if-true YieldingSleeperInterface $this->sleeper
     */
    private function canPause(): bool
    {
        return $this->config->getDriver() === PdoDriver::Sqlite
            && $this->sleeper instanceof YieldingSleeperInterface;
    }
}
