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

namespace FreeDSx\Ldap\Server\Backend;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

/**
 * Read-side backend contract that read-only consumers depend on.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ReadBackendInterface
{
    /**
     * @param SubentryVisibility $subentries Which entry population is in scope; callers state it, as no default is safe for all.
     * @param ?SearchLimits $effectiveLimits Per-request effective limits (time/lookthrough); null uses backend defaults.
     * @param ?PageSlice $slice Read one bounded piece, so the stream reports where it stopped; null reads the result.
     * @param bool $withDerived Whether entries carry the attributes computed per read that the request selects.
     */
    public function search(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls = new ControlBag(),
        ?SearchLimits $effectiveLimits = null,
        ?PageSlice $slice = null,
        bool $withDerived = true,
    ): EntryStream;

    /**
     * The entries a search would match before access control, or null when only reading them can tell.
     *
     * @param ?SearchLimits $effectiveLimits Per-request effective limits (lookthrough); null uses backend defaults.
     * @throws OperationException when more match than the lookthrough limit allows
     */
    public function countMatches(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls = new ControlBag(),
        ?SearchLimits $effectiveLimits = null,
    ): ?int;

    /**
     * The matches ordered ahead of a typedown assertion on the primary sort key, or null when only reading can tell.
     *
     * @throws OperationException
     */
    public function countAhead(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls,
        string $assertion,
        ?SearchLimits $effectiveLimits = null,
    ): ?int;

    /**
     * Fetch a single entry by DN, or return null if it does not exist; linked values are bounded unless asked otherwise.
     */
    public function get(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry;

    /**
     * Fetch a single entry by DN, or answer NO_SUCH_OBJECT carrying the deepest ancestor that exists.
     *
     * @throws OperationException
     */
    public function getOrFail(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): Entry;

    /**
     * Evaluate a compare assertion against an entry already read.
     *
     * @param array<string, true> $withheld Lowercased linked types the caller may not read on the entry.
     *
     * @throws OperationException
     */
    public function compare(
        Entry $entry,
        EqualityFilter $filter,
        array $withheld = [],
    ): bool;

    /**
     * Whether the member is in the group regardless of access control, nested through a back-linked attribute.
     *
     * @throws OperationException
     */
    public function isGroupMember(
        Dn $member,
        Entry $group,
        string $memberAttribute,
    ): bool;
}
