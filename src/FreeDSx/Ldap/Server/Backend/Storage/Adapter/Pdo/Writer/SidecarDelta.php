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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

/**
 * The sidecar row changes needed to update one entry's secondary index from its stored values to its next ones.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SidecarDelta
{
    /**
     * @param list<string> $changedAttributes Lowercased attribute names whose values differed, sorted for lock order.
     * @param list<array{string, string}> $removed [attr_name_lower, value_lower] pairs to delete.
     * @param list<array{string, string, string}> $added [attr_name_lower, value_lower, value_original] rows to insert.
     */
    public function __construct(
        public array $changedAttributes = [],
        public array $removed = [],
        public array $added = [],
    ) {}

    public function isEmpty(): bool
    {
        return $this->changedAttributes === [];
    }
}
