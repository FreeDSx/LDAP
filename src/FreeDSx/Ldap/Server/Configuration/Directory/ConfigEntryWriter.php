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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\UnrecordedChanges;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\SystemToken;

use function ksort;
use function sort;
use function strtolower;

use const SORT_STRING;

/**
 * Writes the entries the server keeps for itself as it starts, journaling each write that changes what is stored.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigEntryWriter
{
    public function __construct(
        private WriteEntryInterface $writes,
        private ReadEntryInterface $storage,
        private TransactionalWriteInterface $transaction,
        private RowLockableInterface $locks,
        private ChangeRecorderInterface $recorder = new UnrecordedChanges(),
    ) {}

    /**
     * @throws EntryAlreadyExistsException when the DN is taken
     */
    public function insert(Entry $entry): void
    {
        $this->transaction->atomic(function () use ($entry): void {
            $this->writes->insert($entry);
            $this->recorder->recordAdd(
                $entry,
                self::context(),
            );
        });
    }

    /**
     * Runs the work as one change that keeps any other writer from the entry.
     *
     * @param callable(): void $work
     * @param-immediately-invoked-callable $work
     *
     * @throws EntryAlreadyExistsException when the work inserts an entry whose DN is taken
     */
    public function whileHolding(
        Dn $dn,
        callable $work,
    ): void {
        $this->transaction->atomic(function () use ($dn, $work): void {
            $this->locks->lockForWrite([$dn->normalize()]);
            $work();
        });
    }

    /**
     * Stores the entry, journaling it only when it differs from the one stored, as an unchanged start must not.
     */
    public function store(
        Entry $entry,
        bool $rebuildIndexes = false,
    ): void {
        $this->transaction->atomic(function () use ($entry, $rebuildIndexes): void {
            $stored = $this->recorder->records()
                ? $this->storage->find($entry->getDn()->normalize())
                : null;

            $this->writes->store(
                $entry,
                $rebuildIndexes,
            );
            $this->record(
                $stored,
                $entry,
            );
        });
    }

    private function record(
        ?Entry $stored,
        Entry $entry,
    ): void {
        if ($stored === null) {
            $this->recorder->recordAdd(
                $entry,
                self::context(),
            );

            return;
        }

        if (self::contentOf($stored) === self::contentOf($entry)) {
            return;
        }

        $this->recorder->recordModify(
            $entry,
            self::context(),
        );
    }

    private static function context(): WriteContext
    {
        return WriteContext::system(
            new SystemToken(),
            new ControlBag(),
        );
    }

    /**
     * The values under each attribute description, in an order that leaves out how either entry happens to hold them.
     *
     * @return array<string, list<string>>
     */
    private static function contentOf(Entry $entry): array
    {
        $content = [];

        foreach ($entry->getAttributes() as $attribute) {
            $values = $attribute->getValues();
            sort(
                $values,
                SORT_STRING,
            );
            $content[strtolower($attribute->getDescription())] = $values;
        }
        ksort($content);

        return $content;
    }
}
