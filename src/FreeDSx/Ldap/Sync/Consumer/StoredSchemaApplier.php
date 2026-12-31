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

namespace FreeDSx\Ldap\Sync\Consumer;

use Closure;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

/**
 * Applies each sync under the schema the replica stores when the sync begins.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredSchemaApplier implements ChangeApplierInterface
{
    private ?ChangeApplierInterface $applier = null;

    private ?ResolvedSchema $schema = null;

    /**
     * @param Closure(ResolvedSchema): ChangeApplierInterface $build
     */
    public function __construct(
        private readonly ServedSchemas $schemas,
        private readonly Closure $build,
    ) {}

    public function beginRefresh(): void
    {
        $this->useStoredSchema()->beginRefresh();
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
        return $this->applier ?? $this->useStoredSchema();
    }

    private function useStoredSchema(): ChangeApplierInterface
    {
        $stored = $this->schemas->readOrLastUsable();

        if ($this->applier !== null && $stored === $this->schema) {
            return $this->applier;
        }
        $this->schema = $stored;

        return $this->applier = ($this->build)($stored);
    }
}
