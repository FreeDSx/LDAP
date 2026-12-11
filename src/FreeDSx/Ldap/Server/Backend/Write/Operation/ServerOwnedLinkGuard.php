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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function sprintf;

/**
 * Refuses a write that links an entry outside the server-owned naming contexts to an entry inside one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerOwnedLinkGuard
{
    public function __construct(
        private ServerOwnedLinkTargets $targets,
        private NamingContextRegistry $registry,
        private LinkedAttributes $linked,
    ) {}

    /**
     * @throws OperationException
     */
    public function assertAddable(Entry $entry): void
    {
        $this->assertNoneServerOwned(
            $entry->getDn(),
            $this->linked->valuesOf($entry),
        );
    }

    /**
     * Only the links the update adds are judged, leaving the links the entry already held alone.
     *
     * @throws OperationException
     */
    public function assertLinkable(
        Entry $before,
        Entry $after,
        LinkDelta $links,
    ): void {
        // An entry stored without its links read keeps the links it held.
        if ($links->isUntouched()) {
            return;
        }
        // A write rewriting every link carries no delta, which leaves its new links to be found between the entries.
        $added = $links->isEmpty()
            ? LinkDelta::between(
                $this->linked->valuesOf($before),
                $this->linked->valuesOf($after),
                $this->linked,
            )
            : $links;

        $this->assertNoneServerOwned(
            $after->getDn(),
            $this->addedBy($added),
        );
    }

    /**
     * @return array<string, list<string>>
     */
    private function addedBy(LinkDelta $links): array
    {
        $added = [];

        foreach ($links->names() as $name) {
            $added[$name] = $links->added($name);
        }

        return $added;
    }

    /**
     * Judged by name alone, refusing a link to an entry that does not exist the same as one to an entry that does.
     *
     * @param array<string, list<string>> $values
     *
     * @throws OperationException
     */
    private function assertNoneServerOwned(
        Dn $owner,
        array $values,
    ): void {
        if ($this->registry->isWithinServerInternal($owner)) {
            return;
        }

        foreach ($values as $name => $targets) {
            foreach ($targets as $value) {
                if ($this->targets->isServerOwned($name, $value)) {
                    $this->refuse($name);
                }
            }
        }
    }

    /**
     * @throws OperationException
     */
    private function refuse(string $name): never
    {
        throw new OperationException(
            sprintf(
                'The attribute "%s" cannot name an entry in a server-owned naming context.',
                $this->linked->primaryName($name),
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }
}
