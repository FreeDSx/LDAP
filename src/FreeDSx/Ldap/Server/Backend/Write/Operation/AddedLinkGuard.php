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
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function sprintf;

/**
 * Refuses a write that links to an entry in a server-owned naming context, or to one the writer may not see.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AddedLinkGuard
{
    public function __construct(
        private ServerOwnedLinkTargets $targets,
        private NamingContextRegistry $registry,
        private LinkedAttributes $linked,
        private LinkTargetVisibility $visibility,
    ) {}

    /**
     * @throws OperationException
     */
    public function assertAddable(
        Entry $entry,
        WriteContext $context,
    ): void {
        $this->assertAllowed(
            $entry->getDn(),
            $this->linked->valuesOf($entry),
            $context,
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
        WriteContext $context,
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

        $this->assertAllowed(
            $after->getDn(),
            $this->addedBy($added),
            $context,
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
     * @param array<string, list<string>> $values
     *
     * @throws OperationException
     */
    private function assertAllowed(
        Dn $owner,
        array $values,
        WriteContext $context,
    ): void {
        $this->assertNoneServerOwned(
            $owner,
            $values,
        );

        // A write the server makes for itself has no identity whose view could hide an entry.
        if ($context->isSystem()) {
            return;
        }
        $this->assertEachVisible(
            $values,
            $context,
        );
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
                    $this->refuseServerOwned($name);
                }
            }
        }
    }

    /**
     * Also judged by name alone, which keeps an entry the writer may not see indistinguishable from a missing one.
     *
     * @param array<string, list<string>> $values
     *
     * @throws OperationException
     */
    private function assertEachVisible(
        array $values,
        WriteContext $context,
    ): void {
        foreach ($values as $name => $targets) {
            foreach ($targets as $value) {
                if (!$this->isNameable($name, $value, $context)) {
                    $this->refuseHidden();
                }
            }
        }
    }

    /**
     * A shared policy may be assigned unseen, as only the manager sees one and administrators assign them.
     */
    private function isNameable(
        string $name,
        string $value,
        WriteContext $context,
    ): bool {
        $isVisible = $this->visibility->isVisible(
            $context->getToken(),
            $name,
            $value,
        );

        return $isVisible || $this->targets->isSharedPolicyAssignment(
            $name,
            $value,
        );
    }

    /**
     * @throws OperationException always
     */
    private function refuseServerOwned(string $name): never
    {
        throw new OperationException(
            sprintf(
                'The attribute "%s" cannot name an entry in a server-owned naming context.',
                $this->linked->primaryName($name),
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    /**
     * @throws OperationException always
     */
    private function refuseHidden(): never
    {
        throw new OperationException(
            AccessControlInterface::ACCESS_DENIED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        );
    }
}
