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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AuthSection;

use function array_diff;
use function array_map;
use function in_array;
use function sprintf;
use function strtolower;

/**
 * Keeps each SASL mechanism allowed while a registered node last bound with it, inside a write's transaction.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeBindMechanismGuard
{
    public function __construct(private ListEntryInterface $lister) {}

    /**
     * The mechanisms the auth settings allow, in lower case, which is none for any other entry.
     *
     * @return array<string>
     */
    public function allowedBy(Entry $entry): array
    {
        if (!$entry->getDn()->equals(ConfigDn::Auth->dn())) {
            return [];
        }

        return array_map(
            strtolower(...),
            $entry->get(AuthSection::SASL_MECHANISM)?->getValues() ?? [],
        );
    }

    /**
     * @param array<string> $allowedBefore
     *
     * @throws OperationException when a mechanism a node binds with is no longer allowed
     */
    public function assertKeepsUsed(
        Entry $updated,
        array $allowedBefore,
    ): void {
        if ($allowedBefore === []) {
            return;
        }
        $removed = array_diff(
            $allowedBefore,
            $this->allowedBy($updated),
        );
        if ($removed === []) {
            return;
        }

        foreach ($this->lister->list(self::nodesWithMechanism())->entries() as $node) {
            $used = $node->get(NodeEntry::ATTRIBUTE_BIND_MECHANISM)?->firstValue();

            if ($used !== null && in_array(strtolower($used), $removed, true)) {
                self::refuse();
            }
        }
    }

    private static function nodesWithMechanism(): StorageListOptions
    {
        return new StorageListOptions(
            scope: new ListScope(
                baseDn: ConfigDn::Nodes->dn()->normalize(),
                subtree: false,
            ),
            filter: new PresentFilter(NodeEntry::ATTRIBUTE_BIND_MECHANISM),
        );
    }

    /**
     * @throws OperationException always
     */
    private static function refuse(): never
    {
        throw new OperationException(
            sprintf(
                'The SASL mechanism is still used by a registered node. Change how the nodes whose %s names it bind first.',
                NodeEntry::ATTRIBUTE_BIND_MECHANISM,
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }
}
