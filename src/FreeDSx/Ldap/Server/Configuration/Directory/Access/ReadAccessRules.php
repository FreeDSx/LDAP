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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Exception\UnreadableAccessRuleException;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;

/**
 * The access rules read from the directory and why any was left out.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReadAccessRules
{
    /**
     * @param list<StoredAccessRule> $rules
     * @param list<UnreadableAccessRuleException> $skipped One for each rule left out.
     */
    public function __construct(
        public array $rules,
        public array $skipped,
    ) {}

    /**
     * Whether the directory stores no rule at all.
     */
    public function isEmpty(): bool
    {
        return $this->rules === [] && $this->skipped === [];
    }
}
