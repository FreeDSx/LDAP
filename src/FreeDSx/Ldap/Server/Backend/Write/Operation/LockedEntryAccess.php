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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\EntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadUpdateTargetInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;

/**
 * Hands a write its target under the lock that keeps a concurrent writer out of the same entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class LockedEntryAccess
{
    public function __construct(
        private TransactionalWriteInterface $transaction,
        private RowLockableInterface $locks,
        private EntryLocator $locator,
        private ReadEntryInterface $reader,
        private CurrentSchemaGuard $schema,
    ) {}

    /**
     * Opens the transaction an entry is added in, before there is anything to lock.
     *
     * @template TResult
     *
     * @param Closure(): TResult $body
     *
     * @return TResult
     *
     * @throws OperationException
     * @throws OutdatedSchemaException
     */
    public function withNewEntry(
        Dn $dn,
        WriteContext $context,
        Closure $body,
    ): mixed {
        return $this->transaction->atomic(fn(): mixed => $this->schema->write(
            $dn,
            $body,
            isChecked: $context->bulkLoadOptions() !== null,
        ));
    }

    /**
     * Locates the entry under the lock, so a missing target answers before any control the write carries is evaluated.
     *
     * @template TResult
     *
     * @param Closure(Entry, list<Dn>): TResult $body Also handed every entry the lock holds.
     * @param list<Dn> $alsoLocked Locked in the same batch as the entry, before anything is read.
     *
     * @return TResult
     *
     * @throws OperationException when nothing is stored at the DN
     */
    public function withEntry(
        Dn $dn,
        WriteContext $context,
        Closure $body,
        EntryProjection $projection = new EntryProjection(linkCap: null),
        array $alsoLocked = [],
    ): mixed {
        return $this->locked(
            $dn,
            function (array $held) use ($dn, $context, $body, $projection): mixed {
                $current = $this->locator->findOrFail(
                    $dn,
                    $projection,
                );
                $context->controlEvaluator()?->evaluateTarget($current);

                return $body(
                    $current,
                    $held,
                );
            },
            $alsoLocked,
        );
    }

    /**
     * The same for a write the server raised itself, where an entry that is gone is an answer rather than a failure.
     *
     * @template TResult
     *
     * @param Closure(EntryUpdateTarget): TResult $body
     *
     * @return ?TResult null when nothing is stored at the DN
     */
    public function withUpdateTargetIfPresent(
        Dn $dn,
        Closure $body,
    ): mixed {
        return $this->locked(
            $dn,
            function () use ($dn, $body): mixed {
                // Stored back with its links left alone.
                $target = $this->findUpdateTarget(
                    $dn,
                    new EntryProjection(linkCap: 0),
                );

                return $target === null
                    ? null
                    : $body($target);
            },
        );
    }

    /**
     * @template TResult
     *
     * @param Closure(EntryUpdateTarget): TResult $body
     *
     * @return TResult
     *
     * @throws OperationException when nothing is stored at the DN
     */
    public function withUpdateTarget(
        Dn $dn,
        WriteContext $context,
        Closure $body,
        EntryProjection $projection,
    ): mixed {
        return $this->locked(
            $dn,
            function () use ($dn, $context, $body, $projection): mixed {
                $target = $this->findUpdateTarget(
                    $dn,
                    $projection,
                ) ?? $this->locator->throwNoSuchObject($dn);
                $context->controlEvaluator()?->evaluateTarget($target->entry);

                return $body($target);
            },
        );
    }

    private function findUpdateTarget(
        Dn $dn,
        EntryProjection $projection,
    ): ?EntryUpdateTarget {
        if ($this->reader instanceof ReadUpdateTargetInterface) {
            return $this->reader->findForUpdate(
                $dn,
                $projection,
            );
        }

        $current = $this->reader->find(
            $dn,
            $projection,
        );

        return $current === null
            ? null
            : new EntryUpdateTarget($current);
    }

    /**
     * @template TResult
     *
     * @param Closure(list<Dn>): TResult $body
     * @param list<Dn> $alsoLocked
     *
     * @return TResult
     *
     * @throws OperationException
     * @throws OutdatedSchemaException
     */
    private function locked(
        Dn $dn,
        Closure $body,
        array $alsoLocked = [],
    ): mixed {
        return $this->transaction->atomic(fn(): mixed => $this->schema->write(
            $dn,
            function () use ($dn, $body, $alsoLocked): mixed {
                $held = $this->locks->lockForWrite([
                    $dn,
                    ...$alsoLocked,
                ]);

                return $body($held);
            },
            $alsoLocked,
        ));
    }
}
