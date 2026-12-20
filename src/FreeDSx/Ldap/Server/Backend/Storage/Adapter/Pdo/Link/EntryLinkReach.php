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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Link;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoLinkReachDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReachInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDescription;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_map;
use function count;
use function is_array;
use function strtolower;

/**
 * Follows a linked attribute through the link table in one recursive query.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryLinkReach implements LinkReachInterface
{
    use PdoColumnCastTrait;

    public function __construct(
        private PdoLinkReachDialectInterface $dialect,
        private PdoConnection $connection,
        private LinkedAttributes $linked,
    ) {}

    public function reachedFrom(
        array $from,
        string $attribute,
    ): LinkReach {
        if ($from === []) {
            return new LinkReach();
        }
        // Links are stored under the type's primary name, whatever alias, OID or options name it.
        $attribute = Attribute::normalizeName(LinkDescription::stored($this->linked->primaryName($attribute))[0]);
        $classes = $this->linked->holderClassesOf($attribute);
        $statement = $this->connection->execute(
            $this->dialect->queryLinkReach(
                count($from),
                $classes === null ? null : count($classes),
            ),
            [
                ...array_map(
                    static fn(Dn $dn): string => $dn->normalizedString(),
                    $from,
                ),
                $attribute,
                $attribute,
                ...array_map(
                    strtolower(...),
                    $classes ?? [],
                ),
            ],
        );
        $entries = [];
        $holders = [];

        while (is_array($row = $statement->fetch())) {
            $uuid = strtolower($this->stringColumn($row['entry_uuid'] ?? null));
            $entries[$uuid] = true;

            if ($this->intColumn($row['is_holder'] ?? null) === 1) {
                $holders[$uuid] = new Dn($this->stringColumn($row['dn'] ?? null));
            }
        }

        return new LinkReach(
            $entries,
            $holders,
        );
    }
}
