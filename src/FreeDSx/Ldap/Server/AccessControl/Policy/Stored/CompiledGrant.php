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

namespace FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;

use function array_map;
use function array_merge;

/**
 * Turns what a stored rule says of one subject into the rules the server evaluates.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CompiledGrant
{
    public function __construct(
        private AccessRule $rule,
        private SubjectMatcherInterface $subject,
        private GrantedEntries $entries,
        private AttributeGrant $attributes,
    ) {}

    /**
     * @return list<AclRuleInterface>
     */
    public function rules(): array
    {
        return array_merge(...array_map(
            $this->rulesFor(...),
            $this->rule->scope->rights,
        ));
    }

    /**
     * @return list<AclRuleInterface>
     */
    private function rulesFor(AccessRight $right): array
    {
        return match ($right) {
            AccessRight::Search => $this->operation(OperationType::Search),
            AccessRight::Compare => $this->operation(OperationType::Compare),
            AccessRight::Delete => $this->operation(OperationType::Delete),
            AccessRight::Rename => $this->operation(OperationType::ModifyDn),
            AccessRight::PasswordModify => $this->operation(
                OperationType::PasswordModify,
                reachesCredentials: true,
            ),
            AccessRight::Add => $this->add(),
            AccessRight::Modify => $this->attributes->modify(),
            AccessRight::Read => $this->attributes->read(),
            AccessRight::Filter => $this->attributes->filter(),
            AccessRight::ReadConfidential => [$this->attributes->confidential()],
            AccessRight::MoveIn => $this->relocation(RelocationAccess::In),
            AccessRight::MoveOut => $this->relocation(RelocationAccess::Out),
            AccessRight::Control => $this->control(),
            AccessRight::Extended => [new ExtendedOperationRule(
                $this->rule->effect,
                $this->subject,
                $this->rule->scope->oids,
            )],
        };
    }

    /**
     * @return list<OperationRule>
     */
    private function operation(
        OperationType $operation,
        bool $reachesCredentials = false,
    ): array {
        return array_map(
            fn(AccessTarget $target): OperationRule => new OperationRule(
                $this->rule->effect,
                $this->subject,
                $this->entries->forOperation(
                    $target,
                    $reachesCredentials,
                ),
                [$operation],
            ),
            $this->rule->scope->targets,
        );
    }

    /**
     * @return list<AclRuleInterface>
     */
    private function add(): array
    {
        $attributes = $this->attributes->add();

        // A deny of some attributes leaves an entry without them free to be added.
        return $this->rule->isAllow() || $this->rule->scope->coversEveryAttribute()
            ? [
                ...$this->operation(OperationType::Add),
                ...$attributes,
            ]
            : $attributes;
    }

    /**
     * @return list<RelocationRule>
     */
    private function relocation(RelocationAccess $direction): array
    {
        return array_map(
            fn(AccessTarget $target): RelocationRule => new RelocationRule(
                $this->rule->effect,
                $this->subject,
                $this->entries->named($target),
                $direction,
            ),
            $this->rule->scope->targets,
        );
    }

    /**
     * @return list<ControlRule>
     */
    private function control(): array
    {
        return array_map(
            fn(AccessTarget $target): ControlRule => new ControlRule(
                $this->rule->effect,
                $this->subject,
                $this->entries->named($target),
                $this->rule->scope->oids,
            ),
            $this->rule->scope->targets,
        );
    }
}
