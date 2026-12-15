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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnusableSubstringIndexException;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;

/**
 * Chooses the substring index a database serves from the index it records and the configured mode.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SubstringIndexChooser
{
    public function __construct(
        private SubstringIndexMode $mode,
        private PdoDriver $driver,
        private bool $initializesSchema,
        private bool $fts5Supported,
    ) {}

    /**
     * The index the configured mode names for a database that records none.
     *
     * @throws UnusableSubstringIndexException when the driver or build cannot maintain the configured index
     */
    public function configured(): SubstringIndexInterface
    {
        return match ($this->mode) {
            SubstringIndexMode::Auto => $this->fts5Available()
                ? new Fts5SubstringIndex()
                : new TrigramSubstringIndex(),
            SubstringIndexMode::Fts5 => $this->fts5(),
            SubstringIndexMode::Trigram => new TrigramSubstringIndex(),
            SubstringIndexMode::None => new NoSubstringIndex(),
        };
    }

    /**
     * The index to serve a database recording the named index, or none, switching to another only when allowed.
     *
     * @throws UnusableSubstringIndexException when the database cannot be served by the index chosen for it
     */
    public function choose(
        ?string $recorded,
        bool $holdsEntries,
        bool $switching,
    ): SubstringIndexInterface {
        if ($recorded === null) {
            return $this->unrecorded(
                $holdsEntries,
                $switching,
            );
        }

        $chosen = $this->mode === SubstringIndexMode::Auto
            ? $this->recorded($recorded)
            : $this->configured();

        if ($chosen->name() === $recorded) {
            return $chosen;
        }

        if (!$switching) {
            // Resolving the record first refuses one this server cannot maintain before suggesting it be configured.
            $current = $this->recorded($recorded);

            throw new UnusableSubstringIndexException(sprintf(
                'The database uses the "%s" substring index, not the configured "%s". Run reindex() to switch, or configure "%s".',
                $current->name(),
                $chosen->name(),
                $current->name(),
            ));
        }

        if (!$this->initializesSchema) {
            throw new UnusableSubstringIndexException(sprintf(
                'Switching the substring index from "%s" to "%s" changes the schema, which needs schema initialization.',
                $recorded,
                $chosen->name(),
            ));
        }

        return $chosen;
    }

    /**
     * Every index this driver could have left in a database, other than the one chosen.
     *
     * @return list<SubstringIndexInterface>
     */
    public function others(SubstringIndexInterface $chosen): array
    {
        $others = [];

        foreach ($this->known() as $index) {
            if ($index->name() !== $chosen->name()) {
                $others[] = $index;
            }
        }

        return $others;
    }

    /**
     * @throws UnusableSubstringIndexException when the database holds entries that the configured index may be missing
     */
    private function unrecorded(
        bool $holdsEntries,
        bool $switching,
    ): SubstringIndexInterface {
        // Entries stored before the database recorded its index may be missing from the one configured now.
        if ($holdsEntries && !$switching && $this->initializesSchema) {
            throw new UnusableSubstringIndexException(
                'The database holds entries but does not record its substring index. Run reindex() to rebuild the index and record it.',
            );
        }

        return $this->configured();
    }

    /**
     * @throws UnusableSubstringIndexException when this build cannot maintain the recorded index
     */
    private function recorded(string $name): SubstringIndexInterface
    {
        foreach ($this->known() as $index) {
            if ($index->name() === $name && $this->isAvailable($index)) {
                return $index;
            }
        }

        throw new UnusableSubstringIndexException(sprintf(
            'The database uses the "%s" substring index, which this server cannot maintain. Set a substring index mode and run reindex() to switch to it.',
            $name,
        ));
    }

    /**
     * @throws UnusableSubstringIndexException when the driver or build lacks FTS5 with the trigram tokenizer
     */
    private function fts5(): Fts5SubstringIndex
    {
        if ($this->driver !== PdoDriver::Sqlite) {
            throw new UnusableSubstringIndexException('The FTS5 substring index is only available on SQLite.');
        }

        if (!$this->fts5Supported) {
            throw new UnusableSubstringIndexException(
                'The FTS5 substring index needs the SQLite trigram tokenizer, which this build lacks.',
            );
        }

        return new Fts5SubstringIndex();
    }

    /**
     * @return list<SubstringIndexInterface>
     */
    private function known(): array
    {
        $known = [
            new NoSubstringIndex(),
            new TrigramSubstringIndex(),
        ];

        if ($this->driver === PdoDriver::Sqlite) {
            $known[] = new Fts5SubstringIndex();
        }

        return $known;
    }

    private function isAvailable(SubstringIndexInterface $index): bool
    {
        return !$index instanceof Fts5SubstringIndex || $this->fts5Available();
    }

    private function fts5Available(): bool
    {
        return $this->driver === PdoDriver::Sqlite && $this->fts5Supported;
    }
}
