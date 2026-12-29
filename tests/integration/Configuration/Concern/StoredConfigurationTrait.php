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

namespace Tests\Integration\FreeDSx\Ldap\Configuration\Concern;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\After;
use PHPUnit\Framework\Attributes\Before;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function sprintf;

/**
 * Gives each test a database of its own that every start, offline write and read opens afresh.
 */
trait StoredConfigurationTrait
{
    private ThrowawaySqliteDatabase $database;

    #[Before]
    protected function createDatabase(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
    }

    #[After]
    protected function dropDatabase(): void
    {
        $this->database->drop();
    }

    /**
     * Prepares the directory as a server does before it takes clients.
     */
    protected function start(?ServerOptions $options = null): void
    {
        Container::forServer($options ?? $this->defaultOptions())
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    protected function replay(
        string $ldif,
        ?ServerOptions $options = null,
    ): void {
        (new LdapServer($options ?? $this->defaultOptions()))->applyChanges(new StringLdifLoader($ldif));
    }

    protected function stored(string $dn): ?Entry
    {
        return Container::forServer($this->defaultOptions())
            ->get(ReadEntryInterface::class)
            ->find((new Dn($dn))->normalize());
    }

    protected function storedOrFail(string $dn): Entry
    {
        return $this->stored($dn) ?? throw new RuntimeException(sprintf(
            'The entry "%s" is not stored.',
            $dn,
        ));
    }

    protected function defaultOptions(): ServerOptions
    {
        return new ServerOptions(TestServerOptions::database($this->database->config()));
    }
}
