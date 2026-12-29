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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use PHPUnit\Framework\Attributes\After;
use PHPUnit\Framework\Attributes\Before;
use PHPUnit\Framework\Attributes\BeforeClass;

/**
 * Gives each test a MySQL database of its own, and skips it when no server is reachable.
 */
trait MysqlDatabaseTrait
{
    private ThrowawayMysqlDatabase $database;

    /**
     * Skips the whole class because a skip ahead of a single test does not stop its setup.
     */
    #[BeforeClass]
    public static function requireMysql(): void
    {
        ThrowawayMysqlDatabase::skipWithoutServer();
    }

    #[Before]
    protected function createDatabase(): void
    {
        $this->database = ThrowawayMysqlDatabase::createOrSkip();
    }

    #[After]
    protected function dropDatabase(): void
    {
        $this->database->drop();
    }
}
