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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter;

/**
 * A single sidecar leaf a composed filter can be driven from: its sub-select WHERE body and that body's parameters.
 */
final readonly class SidecarLeaf
{
    /**
     * @param list<string> $params
     */
    public function __construct(
        public string $condition,
        public array $params,
    ) {}

    /**
     * The sidecar rows the leaf matches, within one naming context when given.
     */
    public function rows(?int $namingContextId = null): LeafRows
    {
        if ($namingContextId === null) {
            return new LeafRows(
                "SELECT 1 FROM entry_attribute_values s WHERE $this->condition",
                $this->params,
            );
        }

        return new LeafRows(
            "SELECT 1 FROM entry_attribute_values s WHERE $this->condition AND s.naming_context_id = ?",
            [
                ...$this->params,
                $namingContextId,
            ],
        );
    }
}
