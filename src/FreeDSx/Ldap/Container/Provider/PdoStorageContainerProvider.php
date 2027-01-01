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

namespace FreeDSx\Ldap\Container\Provider;

use Closure;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PdoDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteLogCleanup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\InMemoryPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\LongReads;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\RoutingPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\StorageConnections;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\DeferredLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\DescendantRenamer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryIndexWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\DnKeyRebuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\SidecarRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Link\EntryLinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Link\LinkReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeyStore;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDirection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryRowCodec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchemaFingerprintStore;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchemaStartup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLookupQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryWalkQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\FilterSelectivity;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListCountQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListCounts;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ScopedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedListReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SqlSortKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedListQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\PdoReplicaPasswordStateStore;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\MysqlFilterDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\SqlFilterDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\SqliteFilterDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\AttributeTargetResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\LeafFilterTranslator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\LinkedFilterTranslator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\SidecarFilterSql;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\SqlFilterTranslator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\SubstringFilterTranslator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexRebuild;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoJournalGeneration;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\LocalStateSupersession;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\SerializingReplicaPasswordStateStore;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\StorageRuntimeInterface;
use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\ServerOptions;

/**
 * Builds the PDO storage graph: one connection per server, with everything that reads or writes through it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PdoStorageContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            PdoDialectInterface::class => $this->makeDialect(...),
            PdoErrorFactory::class => fn(Container $container): PdoErrorFactory => new PdoErrorFactory(
                $this->requirePdoConfig($container)->getDriver(),
            ),
            SubstringIndexChooser::class => $this->makeSubstringIndexChooser(...),
            SubstringIndexSelection::class => static fn(): SubstringIndexSelection => new SubstringIndexSelection(),
            SubstringIndexInterface::class => $this->makeSubstringIndex(...),
            SubstringIndexRebuild::class => $this->makeSubstringIndexRebuild(...),
            SqlFilterDialectInterface::class => $this->makeFilterDialect(...),
            SidecarFilterSql::class => static fn(Container $container): SidecarFilterSql => new SidecarFilterSql(
                $container->get(PdoDialectInterface::class)->readsSubqueriesWhole(),
            ),
            AttributeTargetResolver::class => static fn(Container $container): AttributeTargetResolver
                => new AttributeTargetResolver(
                    $container->get(AttributeContextInterface::class),
                    $container->get(LinkedAttributes::class),
                ),
            LinkedFilterTranslator::class => static fn(Container $container): LinkedFilterTranslator
                => new LinkedFilterTranslator(
                    $container->get(LinkedAttributes::class),
                    $container->get(AttributeIndexForms::class),
                    $container->get(SqlFilterDialectInterface::class),
                ),
            LeafFilterTranslator::class => $this->makeLeafFilterTranslator(...),
            SubstringFilterTranslator::class => $this->makeSubstringFilterTranslator(...),
            FilterTranslatorInterface::class => $this->makeFilterTranslator(...),
            PdoSchema::class => $this->makeSchema(...),
            PdoSchemaStartup::class => $this->makeSchemaStartup(...),
            PdoConnector::class => $this->makeConnector(...),
            ConnectionSettings::class => fn(Container $container): ConnectionSettings => ConnectionSettings::of(
                $this->requirePdoConfig($container),
            ),
            SqliteHeapReading::class => static fn(): SqliteHeapReading => new SqliteHeapReading(),
            WriteScope::class => static fn(): WriteScope => new WriteScope(),
            StorageConnections::class => $this->makeStorageConnections(...),
            PdoConnectionProviderInterface::class => static fn(Container $container): PdoConnectionProviderInterface
                => new RoutingPdoConnectionProvider(
                    $container->get(StorageConnections::class),
                    $container->get(WriteScope::class),
                ),
            ConnectionLoss::class => static fn(Container $container): ConnectionLoss => new ConnectionLoss(
                $container->get(PdoConnectionProviderInterface::class),
                $container->get(PdoErrorFactory::class),
            ),
            PdoConnection::class => $this->makeConnection(...),
            WriterQueueInterface::class => $this->makeWriterQueue(...),
            SidecarRows::class => $this->makeSidecarRows(...),
            EntryIndexWriter::class => $this->makeEntryIndexWriter(...),
            EntryLinks::class => $this->makeEntryLinks(...),
            EntryLinkReach::class => static fn(Container $container): EntryLinkReach => new EntryLinkReach(
                $container->get(PdoDialectInterface::class),
                $container->get(PdoConnection::class),
                $container->get(LinkedAttributes::class),
            ),
            EntryLinkWriter::class => $this->makeEntryLinkWriter(...),
            PendingLinkWriter::class => $this->makePendingLinkWriter(...),
            DeferredLinkWriter::class => $this->makeDeferredLinkWriter(...),
            DnKeyRebuilder::class => $this->makeDnKeyRebuilder(...),
            DescendantRenamer::class => fn(Container $container): DescendantRenamer => new DescendantRenamer(
                $container->get(PdoConnection::class),
                $container->get(PdoDialectInterface::class),
                $this->subtreeScope($container),
            ),
            EntryRowCodec::class => $this->makeEntryRowCodec(...),
            EntryReader::class => $this->makeReader(...),
            EntryLookupQueries::class => static fn(Container $container): EntryLookupQueries => new EntryLookupQueries(
                $container->get(PdoDialectInterface::class),
            ),
            ListScopeConditions::class => static fn(Container $container): ListScopeConditions => new ListScopeConditions(
                $container->get(PdoDialectInterface::class),
            ),
            ScopedListQuery::class => fn(Container $container): ScopedListQuery => new ScopedListQuery(
                $container->get(PdoDialectInterface::class),
                $container->get(ListScopeConditions::class),
                $this->subtreeScope($container),
            ),
            KeyedQueries::class => static fn(Container $container): KeyedQueries => new KeyedQueries(
                $container->get(PdoDialectInterface::class),
                $container->get(ListScopeConditions::class),
            ),
            ListCountQueries::class => static fn(Container $container): ListCountQueries => new ListCountQueries(
                $container->get(PdoDialectInterface::class),
                $container->get(ScopedListQuery::class),
            ),
            SortedListQuery::class => static fn(Container $container): SortedListQuery => new SortedListQuery(
                $container->get(PdoDialectInterface::class),
                $container->get(ScopedListQuery::class),
            ),
            EntryWalkQueries::class => static fn(Container $container): EntryWalkQueries => new EntryWalkQueries(
                $container->get(PdoDialectInterface::class),
                $container->get(ListScopeConditions::class),
            ),
            UnsortedListQueries::class => static fn(Container $container): UnsortedListQueries => new UnsortedListQueries(
                $container->get(PdoDialectInterface::class),
                $container->get(ScopedListQuery::class),
                $container->get(ListScopeConditions::class),
            ),
            SqlSortKeys::class => $this->makeSqlSortKeys(...),
            KeyedRows::class => static fn(Container $container): KeyedRows => new KeyedRows(
                $container->get(PdoConnection::class),
                $container->get(KeyedQueries::class),
            ),
            SortedListReader::class => static fn(Container $container): SortedListReader => new SortedListReader(
                $container->get(KeyedRows::class),
                $container->get(SortedListQuery::class),
            ),
            FilterSelectivity::class => static fn(Container $container): FilterSelectivity => new FilterSelectivity(
                $container->get(PdoConnection::class),
                $container->get(EntryWalkQueries::class),
                $container->get(UnsortedListQueries::class),
            ),
            EntryRows::class => static fn(Container $container): EntryRows => new EntryRows(
                $container->get(PdoConnection::class),
                $container->get(EntryRowCodec::class),
                $container->get(EntryLinks::class),
            ),
            UnsortedReads::class => static fn(Container $container): UnsortedReads => new UnsortedReads(
                $container->get(UnsortedListQueries::class),
                $container->get(EntryWalkQueries::class),
                $container->get(FilterTranslatorInterface::class),
                $container->get(EntryRows::class),
                $container->get(FilterSelectivity::class),
                $container->get(KeyedRows::class),
            ),
            SortedReads::class => static fn(Container $container): SortedReads => new SortedReads(
                $container->get(SortedListReader::class),
                $container->get(KeyedRows::class),
                $container->get(SqlSortKeys::class),
                $container->get(FilterTranslatorInterface::class),
                $container->get(EntryRows::class),
            ),
            ListCounts::class => static fn(Container $container): ListCounts => new ListCounts(
                $container->get(PdoConnection::class),
                $container->get(ListCountQueries::class),
                $container->get(FilterTranslatorInterface::class),
                $container->get(SqlSortKeys::class),
            ),
            EntryLister::class => $this->makeLister(...),
            EntryWriter::class => $this->makeWriter(...),
            NamingContextKeys::class => static fn(Container $container): NamingContextKeys => new NamingContextKeys(
                $container->get(PdoConnection::class),
                $container->get(PdoDialectInterface::class),
                $container->get(NamingContextRegistry::class),
                $container->get(AttributeTypeSpelling::class),
            ),
            NamingContextKeyStore::class => static fn(Container $container): NamingContextKeyStore
                => new NamingContextKeyStore(
                    $container->get(PdoConnection::class),
                    $container->get(PdoDialectInterface::class),
                    $container->get(NamingContextRegistry::class),
                    $container->get(NamingContextKeys::class),
                ),
            PdoSchemaFingerprintStore::class => static fn(Container $container): PdoSchemaFingerprintStore
                => new PdoSchemaFingerprintStore(
                    $container->get(PdoConnection::class),
                    $container->get(PdoDialectInterface::class),
                ),
            PdoChangeJournal::class => $this->makeChangeJournal(...),
            SerializedEntryWriter::class => $this->makeSerializedEntryWriter(...),
            PdoReplicaPasswordStateStore::class => $this->makeReplicaPasswordStateStore(...),
            SerializingReplicaPasswordStateStore::class => $this->makeSerializingReplicaPasswordStateStore(...),
        ];
    }

    private function makeDialect(Container $container): PdoDialectInterface
    {
        return match ($this->requirePdoConfig($container)->getDriver()) {
            PdoDriver::Sqlite => new SqliteDialect(),
            PdoDriver::Mysql => new MysqlDialect(),
        };
    }

    private function makeSubstringIndexChooser(Container $container): SubstringIndexChooser
    {
        $config = $this->requirePdoConfig($container);

        return new SubstringIndexChooser(
            $config->getSubstringIndexMode(),
            $config->getDriver(),
            $config->getInitializeSchema(),
            $config->getDriver() === PdoDriver::Sqlite && Fts5SubstringIndex::isSupported(),
        );
    }

    /**
     * Opens the connection before reading the choice, since the database's first connection chooses the index.
     */
    private function makeSubstringIndex(Container $container): SubstringIndexInterface
    {
        $container->get(PdoConnection::class);
        $selection = $container->get(SubstringIndexSelection::class);

        // A connection handed to the container is never readied by it, leaving the configured index to stand in.
        return $selection->isSelected()
            ? $selection->index()
            : $container->get(SubstringIndexChooser::class)->configured();
    }

    private function makeSubstringIndexRebuild(Container $container): SubstringIndexRebuild
    {
        return new SubstringIndexRebuild(
            $container->get(PdoConnection::class),
            $container->get(PdoSchema::class),
            $container->get(PdoDialectInterface::class),
            $container->get(SubstringIndexChooser::class),
            $container->get(SubstringIndexInterface::class),
            $this->requirePdoConfig($container)->getInitializeSchema(),
        );
    }

    private function makeFilterDialect(Container $container): SqlFilterDialectInterface
    {
        return match ($this->requirePdoConfig($container)->getDriver()) {
            PdoDriver::Sqlite => new SqliteFilterDialect(),
            PdoDriver::Mysql => new MysqlFilterDialect(),
        };
    }

    private function makeLeafFilterTranslator(Container $container): LeafFilterTranslator
    {
        return new LeafFilterTranslator(
            $container->get(SqlFilterDialectInterface::class),
            $container->get(SidecarFilterSql::class),
            $container->get(LinkedFilterTranslator::class),
            $container->get(AttributeContextInterface::class),
            $container->get(AttributeIndexForms::class),
            $container->get(AttributeTargetResolver::class),
        );
    }

    private function makeSubstringFilterTranslator(Container $container): SubstringFilterTranslator
    {
        return new SubstringFilterTranslator(
            $container->get(SqlFilterDialectInterface::class),
            $container->get(SidecarFilterSql::class),
            $container->get(AttributeContextInterface::class),
            $container->get(AttributeIndexForms::class),
            $container->get(SubstringIndexInterface::class),
            $container->get(AttributeTargetResolver::class),
        );
    }

    private function makeFilterTranslator(Container $container): FilterTranslatorInterface
    {
        return new SqlFilterTranslator(
            $container->get(AttributeContextInterface::class),
            $container->get(SidecarFilterSql::class),
            $container->get(LeafFilterTranslator::class),
            $container->get(SubstringFilterTranslator::class),
        );
    }

    private function makeSchema(Container $container): PdoSchema
    {
        return new PdoSchema(
            $container->get(PdoDialectInterface::class),
            $container->get(PdoErrorFactory::class),
        );
    }

    private function makeSchemaStartup(Container $container): PdoSchemaStartup
    {
        return new PdoSchemaStartup(
            $container->get(PdoSchema::class),
            $container->get(SubstringIndexChooser::class),
            $container->get(SubstringIndexSelection::class),
            $container->get(PdoErrorFactory::class),
            $this->requirePdoConfig($container)->getInitializeSchema(),
        );
    }

    private function makeConnector(Container $container): PdoConnector
    {
        return new PdoConnector(
            $this->requirePdoConfig($container),
            $container->get(ConnectionSettings::class),
            $container->get(PdoSchemaStartup::class),
            $container->get(PdoErrorFactory::class),
            $container->get(SqliteHeapReading::class),
            $container->get(PhpRuntime::class),
            $container->get(PhpIni::class),
        );
    }

    private function makeStorageConnections(Container $container): StorageConnections
    {
        $config = $this->requirePdoConfig($container);
        $connector = $container->get(PdoConnector::class);
        $initial = $connector->bootstrap();

        if ($config->isMultiProcessSafe()) {
            return $container->get(StorageRuntimeInterface::class)->connections(
                $config,
                $initial,
                $connector->open(...),
            );
        }

        // A database no other process can share lives in its connection, and a new one would open it empty.
        $only = new InMemoryPdoConnectionProvider(
            $initial,
            $container->get(PdoDialectInterface::class),
        );

        return new StorageConnections(
            $only,
            $only,
        );
    }

    private function makeConnection(Container $container): PdoConnection
    {
        $provider = $container->get(PdoConnectionProviderInterface::class);
        $errors = $container->get(PdoErrorFactory::class);
        $connectionLoss = $container->get(ConnectionLoss::class);
        $statements = new PdoStatementPool(
            $provider,
            $errors,
            $connectionLoss,
        );

        return new PdoConnection(
            $provider,
            $statements,
            new PdoTransactor(
                $provider,
                $this->makeTransactions($container),
                $errors,
                $connectionLoss,
                $container->get(SleeperInterface::class),
            ),
            $this->makeLongReads(
                $container,
                $statements,
            ),
        );
    }

    private function makeTransactions(Container $container): PdoTransactionDialectInterface
    {
        $dialect = $container->get(PdoDialectInterface::class);
        $config = $this->requirePdoConfig($container);

        if ($config->getDriver() !== PdoDriver::Sqlite || !$config->isMultiProcessSafe()) {
            return $dialect;
        }

        $clock = $container->get(ClockInterface::class);
        $transactions = $container->get(WorkerLimits::class)->areNeeded()
            ? new PausingSqliteTransactions(
                $dialect,
                $container->get(PdoErrorFactory::class),
                $container->get(SleeperInterface::class),
                $clock,
                $config->getSqliteBusyTimeout(),
            )
            : $dialect;

        return new SqliteLogCleanup(
            $transactions,
            $clock,
            $config->getSqliteBusyTimeout(),
        );
    }

    private function makeLongReads(
        Container $container,
        PdoStatementPool $others,
    ): ?LongReads {
        $provider = $container->get(StorageConnections::class)->longReads;
        if ($provider === null) {
            return null;
        }
        $errors = $container->get(PdoErrorFactory::class);

        return new LongReads(
            new PdoStatementPool(
                $provider,
                $errors,
                new ConnectionLoss(
                    $provider,
                    $errors,
                ),
            ),
            $others,
        );
    }

    private function makeWriterQueue(Container $container): WriterQueueInterface
    {
        return $container->get(StorageRuntimeInterface::class)->writerQueue(
            $this->requirePdoConfig($container),
            $container->get(WriteScope::class),
            static function (Closure $batch) use ($container): void {
                // Resolved in the batch to keep the queue itself from opening a connection.
                $container->get(PdoConnection::class)->atomic(static fn() => $batch());
            },
        );
    }

    private function makeEntryRowCodec(Container $container): EntryRowCodec
    {
        return new EntryRowCodec($container->get(LinkedAttributes::class));
    }

    private function makeSidecarRows(Container $container): SidecarRows
    {
        return new SidecarRows(
            $container->get(AttributeIndexForms::class),
            $container->get(LinkedAttributes::class),
            $container->get(SubstringIndexInterface::class),
        );
    }

    private function makeEntryIndexWriter(Container $container): EntryIndexWriter
    {
        return new EntryIndexWriter(
            $container->get(PdoDialectInterface::class),
            $container->get(PdoConnection::class),
            $container->get(SidecarRows::class),
            $container->get(AttributeIndexForms::class),
            $container->get(SubstringIndexInterface::class),
        );
    }

    private function makeEntryLinkWriter(Container $container): EntryLinkWriter
    {
        return new EntryLinkWriter(
            $container->get(PdoDialectInterface::class),
            $container->get(PdoConnection::class),
            $container->get(LinkedAttributes::class),
            $container->get(PendingLinkWriter::class),
        );
    }

    private function makePendingLinkWriter(Container $container): PendingLinkWriter
    {
        return new PendingLinkWriter(
            $container->get(PdoDialectInterface::class),
            $container->get(PdoConnection::class),
        );
    }

    private function makeDeferredLinkWriter(Container $container): DeferredLinkWriter
    {
        return new DeferredLinkWriter(
            $container->get(PdoDialectInterface::class),
            $container->get(PdoConnection::class),
            $container->get(LinkedAttributes::class),
            $container->get(EntryLinkWriter::class),
            $container->get(PendingLinkWriter::class),
        );
    }

    private function makeDnKeyRebuilder(Container $container): DnKeyRebuilder
    {
        return new DnKeyRebuilder(
            $container->get(PdoConnection::class),
            $container->get(PdoErrorFactory::class),
            $container->get(PdoDialectInterface::class),
        );
    }

    private function makeEntryLinks(Container $container): EntryLinks
    {
        $dialect = $container->get(PdoDialectInterface::class);
        $connection = $container->get(PdoConnection::class);
        $linked = $container->get(LinkedAttributes::class);

        return new EntryLinks(
            $dialect,
            $connection,
            $linked,
            new LinkReader(
                $dialect,
                $connection,
                LinkDirection::Forward,
                $linked,
            ),
            new LinkReader(
                $dialect,
                $connection,
                LinkDirection::Backward,
                $linked,
            ),
            expandSparseBatches: $this->requirePdoConfig($container)->getDriver() === PdoDriver::Mysql,
        );
    }

    private function makeChangeJournal(Container $container): PdoChangeJournal
    {
        $dialect = $container->get(PdoDialectInterface::class);
        $connection = $container->get(PdoConnection::class);
        $writes = $container->get(WriterQueueInterface::class);

        return new PdoChangeJournal(
            $connection,
            $dialect,
            new PdoJournalGeneration(
                $dialect,
                $connection,
                $writes,
            ),
            $container->get(ServerOptions::class)
                ->getReplicationConfig()
                ->getOrigin(),
            sleeper: $container->get(SleeperInterface::class),
            writes: $writes,
        );
    }

    private function makeReader(Container $container): EntryReader
    {
        return new EntryReader(
            $container->get(PdoConnection::class),
            $container->get(PdoDialectInterface::class),
            $container->get(EntryRowCodec::class),
            $container->get(EntryLinks::class),
        );
    }

    private function makeLister(Container $container): EntryLister
    {
        return new EntryLister(
            $container->get(UnsortedReads::class),
            $container->get(SortedReads::class),
            $container->get(ListCounts::class),
            $container->get(EntryRows::class),
            $container->get(PdoConnection::class),
            $container->get(EntryLookupQueries::class),
            $container->get(NamingContextKeys::class),
        );
    }

    private function makeSqlSortKeys(Container $container): SqlSortKeys
    {
        return new SqlSortKeys(
            $container->get(AttributeContextInterface::class),
            $container->get(AttributeIndexForms::class),
            $container->get(LinkedAttributes::class),
        );
    }

    /**
     * @throws RuntimeException when the mbstring extension, which renames slice DNs with, is not loaded
     */
    private function makeWriter(Container $container): EntryWriter
    {
        if (!extension_loaded('mbstring')) {
            throw new RuntimeException('The PDO storage backend requires the "mbstring" extension.');
        }

        return new EntryWriter(
            $container->get(PdoConnection::class),
            $container->get(PdoDialectInterface::class),
            $container->get(EntryReader::class),
            $container->get(EntryIndexWriter::class),
            $container->get(EntryLinkWriter::class),
            $container->get(PendingLinkWriter::class),
            $container->get(EntryRowCodec::class),
            $container->get(PdoErrorFactory::class),
            $container->get(DescendantRenamer::class),
            $container->get(NamingContextKeys::class),
        );
    }

    /**
     * A replica can hold an entry whose parent is not stored, which its ancestor's subtree must still take.
     */
    private function subtreeScope(Container $container): DescendantScope
    {
        return $container->get(ServerOptions::class)->getReplicationConfig()->isConsumer()
            ? DescendantScope::DnSuffix
            : DescendantScope::ParentLinks;
    }

    private function makeSerializedEntryWriter(Container $container): SerializedEntryWriter
    {
        return new SerializedEntryWriter(
            $container->get(EntryWriter::class),
            $container->get(PdoConnection::class),
            $container->get(WriterQueueInterface::class),
        );
    }

    private function makeReplicaPasswordStateStore(Container $container): PdoReplicaPasswordStateStore
    {
        return new PdoReplicaPasswordStateStore(
            $container->get(PdoConnection::class),
            $container->get(PdoDialectInterface::class),
            $container->get(LocalStateSupersession::class),
        );
    }

    private function makeSerializingReplicaPasswordStateStore(Container $container): SerializingReplicaPasswordStateStore
    {
        return new SerializingReplicaPasswordStateStore(
            $container->get(PdoReplicaPasswordStateStore::class),
            $container->get(WriterQueueInterface::class),
        );
    }

    private function requirePdoConfig(Container $container): PdoConfig
    {
        $config = $container->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig();

        if (!$config instanceof PdoConfig) {
            throw new RuntimeException('The PDO storage backend requires a PdoConfig storage config.');
        }

        return $config;
    }
}
