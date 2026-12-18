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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;

use function strtolower;

/**
 * Finds the entry a sync's base names, and whether it is still the one the sync started on (RFC 4533 §3.5.1).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncBaseLocator
{
    public function __construct(
        private ReadEntryInterface $entries,
        private AliasResolver $aliases,
        private EntryLocator $locator,
    ) {}

    /**
     * The search's base anchored at the entry it names, which is the entry any alias it was found through led to.
     *
     * @throws OperationException when the base is missing, or the name the client gave now leads elsewhere.
     */
    public function anchor(
        SearchRequest $request,
        Dn $requested,
    ): SyncBase {
        $baseDn = $request->getBaseDn() ?? new Dn('');

        if ($baseDn->toString() === '') {
            return SyncBase::root();
        }
        $entry = $this->entries->find(
            $baseDn->normalize(),
            $this->identity(),
        ) ?? $this->locator->throwNoSuchObject($baseDn);

        $base = SyncBase::anchoredAt(
            $requested,
            $request->getDereferenceAliases() === SearchRequest::DEREF_FINDING_BASE_OBJECT,
            $entry,
        );

        // An alias retargeted since it was followed leaves the search on an entry the client's name no longer finds.
        if ($base->dereferences && !$this->isUnchanged($base)) {
            throw new OperationException(
                'The search base has changed.',
                ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            );
        }

        return $base;
    }

    /**
     * Whether the base still names the entry it was anchored at, under the same name.
     *
     * @throws OperationException
     */
    public function isUnchanged(SyncBase $base): bool
    {
        if (!$base->isAnchored()) {
            return true;
        }

        try {
            $entry = $this->resolve($base);
        } catch (OperationException $e) {
            // An alias that now dangles or loops leads to no entry at all.
            if ($e->getCode() !== ResultCode::ALIAS_PROBLEM) {
                throw $e;
            }

            return false;
        }

        return $entry !== null && $base->isHeldBy($entry);
    }

    /**
     * @throws OperationException
     */
    private function resolve(SyncBase $base): ?Entry
    {
        $entry = $this->entries->find(
            $base->requested->normalize(),
            $this->identity(),
        );

        if ($entry === null || !$base->dereferences || !$this->aliases->isAlias($entry)) {
            return $entry;
        }

        return $this->aliases->follow(
            $entry,
            $this->identity(),
        );
    }

    private function identity(): EntryProjection
    {
        return new EntryProjection(
            [
                strtolower(AttributeTypeOid::NAME_ENTRY_UUID),
                strtolower(AttributeTypeOid::NAME_OBJECT_CLASS),
                strtolower(AttributeTypeOid::NAME_ALIASED_OBJECT_NAME),
            ],
            linkCap: 0,
        );
    }
}
