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

namespace FreeDSx\Ldap\Server\AccessControl\Rule;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

/**
 * A rule in the ordered operation-rule list, deciding an operation on an entry, or a Modify of some of its attributes.
 *
 * Implemented by OperationRule and AttributeModifyRule only, as the rule sets accept no other kind of rule.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface OperationRuleInterface extends AclRuleInterface
{
    public function getTarget(): TargetMatcherInterface;

    /**
     * Whether this rule decides the whole operation, whatever attributes it touches.
     */
    public function decides(OperationType $operation): bool;

    /**
     * The given normalized attribute names this rule decides for a Modify, none when it takes no part in one.
     *
     * @param list<string> $attributes
     * @return list<string>
     */
    public function covering(array $attributes): array;
}
