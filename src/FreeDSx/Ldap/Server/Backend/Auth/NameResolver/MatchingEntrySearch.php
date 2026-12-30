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

namespace FreeDSx\Ldap\Server\Backend\Auth\NameResolver;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function count;

/**
 * Finds the entries a name can mean and stops at the second.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MatchingEntrySearch
{
    private const ENOUGH_TO_BE_AMBIGUOUS = 2;

    public function __construct(
        private ReadBackendInterface $backend,
        private string $baseDn = '',
    ) {}

    /**
     * @return list<Entry>
     *
     * @throws OperationException
     */
    public function matching(FilterInterface $filter): array
    {
        $request = (new SearchRequest($filter))
            ->base($this->baseDn)
            ->sizeLimit(self::ENOUGH_TO_BE_AMBIGUOUS);

        $stream = $this->backend->search(
            $request,
            SubentryVisibility::Hide,
            new ControlBag(),
        );

        $entries = [];

        foreach ($stream->entries() as $entry) {
            $entries[] = $entry;

            if (count($entries) === self::ENOUGH_TO_BE_AMBIGUOUS) {
                break;
            }
        }

        return $entries;
    }
}
