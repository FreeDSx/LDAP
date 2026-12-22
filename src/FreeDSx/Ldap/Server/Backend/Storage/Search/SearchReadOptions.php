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

namespace FreeDSx\Ldap\Server\Backend\Storage\Search;

use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\SearchLimits;

/**
 * The limits, slice, attributes and cancellation signal for a backend search.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SearchReadOptions
{
    /**
     * @param ?SearchLimits $limits Per-request limits, or null for the backend's own.
     * @param ?PageSlice $slice Reads one bounded piece of the result, or null to read the whole of it.
     * @param SearchAttributes $attributes What each match must carry.
     * @param OperationSignalInterface $signal Stops the read once the client gives up on the operation it serves.
     * @param bool $withSizeHint Whether the search size limit can guide the first batch of entries.
     */
    public function __construct(
        public ?SearchLimits $limits = null,
        public ?PageSlice $slice = null,
        public SearchAttributes $attributes = SearchAttributes::Requested,
        public OperationSignalInterface $signal = new NoOperationSignal(),
        public bool $withSizeHint = true,
    ) {}
}
