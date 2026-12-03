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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;

/**
 * Refuses a VLV target value not encoded for the primary sort key's ordering rule (draft-ietf-ldapext-ldapv3-vlv-09).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ValueTargetValidator
{
    public function __construct(
        private Schema $schema,
        private AttributeSyntaxResolver $syntaxes,
    ) {}

    /**
     * @throws VlvRefusedException
     */
    public function assertValid(ValueTarget $target): void
    {
        if ($this->isValid($target)) {
            return;
        }

        throw new VlvRefusedException(
            ResultCode::INAPPROPRIATE_MATCHING,
            'The VLV target value is not valid for the primary sort key.',
        );
    }

    /**
     * The rule the key names is checked first, then the attribute's own ordering rule, then the attribute's syntax.
     */
    private function isValid(ValueTarget $target): bool
    {
        $attribute = $target->primaryKey->getAttribute();
        $rule = $target->primaryKey->getOrderingRule() ?? $this->schema->getOrderingRuleOid($attribute);
        $syntaxOid = $rule === null
            ? null
            : $this->schema->getMatchingRule($rule)?->syntaxOid;

        if ($syntaxOid === null) {
            return $this->syntaxes->conforms(
                $attribute,
                $target->assertion,
            );
        }

        return $this->syntaxes->conformsToSyntax(
            $syntaxOid,
            $target->assertion,
        );
    }
}
