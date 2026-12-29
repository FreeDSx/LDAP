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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\LinkedValueFilter;
use FreeDSx\Ldap\Sync\Consumer\ReplicaMoves;
use FreeDSx\Ldap\Sync\Consumer\VerbatimStorageApplier;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Sync\VerbatimStorageApplierTests;

/**
 * Holds the verbatim applier to its shared behaviour on MySQL, in a database of its own per test and gated on MYSQL_DSN.
 */
final class VerbatimStorageApplierMysqlTest extends TestCase
{
    use MysqlDatabaseTrait;
    use ServerContainerTrait;
    use VerbatimStorageApplierTests;

    protected function setUp(): void
    {
        $lister = $this->fromContainer(ListEntryInterface::class);
        $this->reader = $this->fromContainer(ReadEntryInterface::class);
        $this->writer = $this->fromContainer(WriteEntryInterface::class);
        $this->subject = new VerbatimStorageApplier(
            $lister,
            $this->writer,
            $this->reader,
            $this->fromContainer(TransactionalWriteInterface::class),
            new ReplicaMoves(
                $this->reader,
                $lister,
                $this->writer,
                $this->fromContainer(NamingContextRegistry::class),
                $this->fromContainer(AttributeTypeSpelling::class),
            ),
            $this->fromContainer(DeferredLinksInterface::class),
            new LinkedValueFilter(
                $this->fromContainer(LinkedAttributes::class),
                $this->fromContainer(ServerOwnedLinkTargets::class),
            ),
            $this->fromContainer(NamingContextRegistry::class),
            $this->recordingEventLogger(),
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::replicaOn($this->database->config());
    }
}
