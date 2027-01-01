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

namespace FreeDSx\Ldap\Sync\Consumer\Schema;

use Closure;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

/**
 * Applies each sync under the schema chosen for its connection.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredSchemaApplier implements ChangeApplierInterface
{
    private ?ChangeApplierInterface $applier = null;

    private ?ResolvedSchema $builtUnder = null;

    /**
     * @param Closure(ResolvedSchema): ChangeApplierInterface $build
     */
    public function __construct(
        private readonly DataSyncSchema $schema,
        private readonly Closure $build,
    ) {}

    public function beginRefresh(): void
    {
        $this->applier()->beginRefresh();
    }

    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void {
        $this->applier()->apply(
            $result,
            $session,
        );
    }

    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
        $this->applier()->applyIdSet(
            $result,
            $session,
        );
    }

    public function settle(): void
    {
        $this->applier()->settle();
    }

    public function reconcile(): void
    {
        $this->applier()->reconcile();
    }

    public function completeRefresh(): void
    {
        $this->applier()->completeRefresh();
    }

    public function linkHeldValues(): void
    {
        $this->applier()->linkHeldValues();
    }

    private function applier(): ChangeApplierInterface
    {
        $schema = $this->schema->current();

        if ($this->applier !== null && $schema === $this->builtUnder) {
            return $this->applier;
        }
        $this->builtUnder = $schema;

        return $this->applier = ($this->build)($schema);
    }
}
