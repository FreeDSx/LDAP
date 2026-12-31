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

namespace FreeDSx\Ldap;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\InvalidDnSyntaxException;
use FreeDSx\Ldap\Exception\LdifParseException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnKeyCollisionException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnusableSubstringIndexException;
use FreeDSx\Ldap\Ldif\LdifChangeRecord;
use FreeDSx\Ldap\Ldif\LdifParser;
use FreeDSx\Ldap\Ldif\Url\LdifUrlResolverInterface;
use FreeDSx\Ldap\Ldif\Loader\LdifLoaderInterface;
use FreeDSx\Ldap\Ldif\Output\LdifOutputInterface;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\EntryIndexReindexer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DirectoryDumper;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DumpOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedStream;
use FreeDSx\Ldap\Server\Backend\Write\OfflineWrites;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\System\Process\ProcessTitle;
use FreeDSx\Socket\Exception\ConnectionException;
use Generator;

/**
 * The LDAP server.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LdapServer
{
    private Container $container;

    public function __construct(
        private readonly ServerOptions $options,
        ?Container $container = null,
    ) {
        $this->container = $container ?? Container::forServer($this->options);
    }

    /**
     * Runs the LDAP server. Binds the socket and starts accepting client connections.
     *
     * @throws ConnectionException
     * @throws RuntimeException when the server cannot run with its configuration.
     * @throws InvalidArgumentException when a stored setting or a schema cannot be used
     */
    public function run(): void
    {
        $this->initialization()->start();
        $this->container->get(ProcessTitle::class)->nameMain();
        $this->container->get(ServerRunnerInterface::class)->run();
    }

    /**
     * Get the options currently set for the LDAP server.
     */
    public function getOptions(): ServerOptions
    {
        return $this->options;
    }

    /**
     * Bulk-loads LDIF content records into the configured storage as one atomic batch.
     *
     * Use {@see applyChanges()} instead to replay a changelog (modify/delete/rename) through the live write path.
     *
     * @throws LdifParseException when the LDIF cannot be parsed
     * @throws RuntimeException when the LDIF contains a non-add change record, or the configuration is refused
     * @throws InvalidArgumentException when the creator DN is malformed or a stored setting cannot be read
     * @throws RecordRefusedException when an entry is refused, naming its DN and LDIF line
     * @throws OperationException when the batch is refused as a whole, such as for a reference nothing in it resolves
     * @throws StorageBusyException when a write keeps conflicting with concurrent writes
     */
    public function seed(
        LdifLoaderInterface $loader,
        SeedOptions $options = new SeedOptions(),
    ): self {
        return $this->import(
            $this->parseLdif(
                $loader,
                $options->getUrlResolver(),
            ),
            $options,
        );
    }

    /**
     * Bulk-imports entries already in hand, for a caller building them rather than reading LDIF.
     *
     * @param iterable<Entry> $entries Depth-first, since a parent has to exist before the entries beneath it.
     *
     * @throws RuntimeException when the configuration is refused
     * @throws InvalidArgumentException when the creator DN is malformed or a stored setting cannot be read
     * @throws RecordRefusedException when an entry is refused, naming its DN
     * @throws OperationException when the batch is refused as a whole, such as for a reference nothing in it resolves
     * @throws StorageBusyException when a write keeps conflicting with concurrent writes
     */
    public function seedEntries(
        iterable $entries,
        SeedOptions $options = new SeedOptions(),
    ): self {
        return $this->import(
            self::addRecordsOf($entries),
            $options,
        );
    }

    /**
     * Replays an LDIF changelog against the configured backend via the live write path.
     *
     * Use {@see seed()} instead for bulk initial provisioning of content records straight to storage.
     *
     * @throws LdifParseException when the LDIF cannot be parsed
     * @throws RuntimeException when the configuration is refused
     * @throws InvalidArgumentException when a stored setting cannot be read
     * @throws RecordRefusedException when a record is refused, such as a missing entry, naming its DN and LDIF line
     * @throws StorageBusyException when a write keeps conflicting with concurrent writes
     */
    public function applyChanges(
        LdifLoaderInterface $loader,
        ReplayOptions $options = new ReplayOptions(),
    ): self {
        $this->container->get(OfflineWrites::class)->replay(
            $this->parseLdif(
                $loader,
                $options->getUrlResolver(),
            ),
            $options,
        );

        return $this;
    }

    /**
     * Streams the configured storage backend's entries as RFC 2849 LDIF content records to the given output.
     *
     * Symmetric with {@see seed()}: the LDIF of a dump with no base re-seeds the directory verbatim, including
     * operational attributes.
     *
     * @throws RuntimeException when the configuration is refused
     * @throws InvalidArgumentException when a stored schema cannot be used, or LDIF cannot write an attribute description
     */
    public function dump(
        LdifOutputInterface $output,
        DumpOptions $options = new DumpOptions(),
    ): self {
        $dumper = $this->container->get(DirectoryDumper::class);
        $this->prepareToRead();

        $output->write($dumper->dump($options));

        return $this;
    }

    /**
     * Rebuilds the configured backend's stored DN keys and secondary indexes from the entries themselves.
     *
     * Needed after changing substring indexing, an attribute's matching rules or the declared naming contexts, or after
     * upgrading to a release that changes how DNs or values are normalized.
     *
     * @throws RuntimeException when the configuration is refused
     * @throws DnKeyCollisionException when two entries' DNs now share one key
     * @throws DnTooLongException when a rebuilt DN key exceeds what the storage holds
     * @throws InvalidDnSyntaxException when a stored DN no longer parses
     * @throws OutsideNamingContextException when a stored entry lies outside every declared naming context
     * @throws InvalidArgumentException when a stored schema cannot be used
     */
    public function reindex(): self
    {
        // Set before the storage first connects, which is when its substring index is chosen.
        $this->container->get(SubstringIndexSelection::class)->allowSwitch();
        // A replica that cannot use a stored set would otherwise index its attributes wrongly.
        $this->container->get(ServedSchemas::class)->read();
        $reindexer = $this->container->get(EntryIndexReindexer::class);
        $this->prepareToRead();

        try {
            $reindexer->reindex();
        } finally {
            $this->drainWrites();
        }

        return $this;
    }

    /**
     * The full SQL schema this server's PDO storage runs on as a runnable script.
     *
     * @throws RuntimeException when the configured storage is not PDO storage
     * @throws UnusableSubstringIndexException when the driver or build cannot maintain the configured substring index
     */
    public function schemaDdl(): string
    {
        $schema = $this->container->get(PdoSchema::class);

        return $schema->ddl($this->container->get(SubstringIndexChooser::class)->configured());
    }

    /**
     * @throws InvalidArgumentException when a stored setting or a schema cannot be used
     */
    private function initialization(): ServerInitialization
    {
        try {
            return $this->container->get(ServerInitialization::class);
        } catch (UnreadableEntryException $e) {
            ServerInitialization::recordRefusal(
                new EventLogger(
                    $this->options->getLogger(),
                    $this->options->getEventLogPolicy(),
                ),
                $e,
            );

            throw $e;
        }
    }

    /**
     * Releases whatever the write path keeps between writes once a reindex finishes.
     *
     * Under Swoole that helper is a coroutine, and one still waiting for work holds open the scope it was spawned in.
     */
    private function drainWrites(): void
    {
        $writes = $this->container->get(WriteEntryInterface::class);

        if ($writes instanceof DrainableWritesInterface) {
            $writes->drainWrites();
        }
    }

    /**
     * @throws RuntimeException when the configuration is refused
     */
    private function prepareToRead(): void
    {
        $this->container->get(DirectoryPreparationInterface::class)->prepareToRead();
    }

    /**
     * @param iterable<LdifChangeRecord> $records
     * @throws RuntimeException when a record is not an add, or the configuration is refused
     * @throws RecordRefusedException when an entry is refused
     * @throws OperationException when the batch is refused as a whole
     */
    private function import(
        iterable $records,
        SeedOptions $options,
    ): self {
        $stream = new SeedStream($records);

        try {
            $this->container->get(OfflineWrites::class)->import(
                $stream,
                $options,
            );
        } catch (AnswerableExceptionInterface $e) {
            $refused = $stream->current();

            if ($refused === null) {
                throw $e;
            }

            throw new RecordRefusedException(
                $e,
                OperationTargetDn::of($refused->request) ?? new Dn(''),
                $refused->line,
            );
        }

        return $this;
    }

    /**
     * @param iterable<Entry> $entries
     * @return Generator<LdifChangeRecord>
     */
    private static function addRecordsOf(iterable $entries): Generator
    {
        foreach ($entries as $entry) {
            yield new LdifChangeRecord(new AddRequest($entry));
        }
    }

    /**
     * @return Generator<LdifChangeRecord>
     * @throws LdifParseException
     */
    private function parseLdif(
        LdifLoaderInterface $loader,
        LdifUrlResolverInterface $urlResolver,
    ): Generator {
        return $this->container->get(LdifParser::class)
            ->parse(
                $loader,
                $urlResolver,
            );
    }
}
