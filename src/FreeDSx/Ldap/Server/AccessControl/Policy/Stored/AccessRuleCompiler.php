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

use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;

use function array_map;

/**
 * Turns the stored rules into the rules the server evaluates.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRuleCompiler
{
    public function __construct(private Schema $schema) {}

    /**
     * @param list<AccessRule> $rules In the order they are evaluated.
     *
     * @return list<AclRuleInterface>
     */
    public function compile(array $rules): array
    {
        $matchers = new SubjectMatchers();
        $compiled = [];

        foreach ($rules as $rule) {
            $attributes = CoveredAttributes::of(
                $rule->scope,
                $this->schema,
            );

            foreach ($rule->subjects as $subject) {
                $matcher = $matchers->for($subject);
                $entries = new GrantedEntries(
                    $rule,
                    $subject->getKind(),
                );
                $grant = new CompiledGrant(
                    $rule,
                    $matcher,
                    $entries,
                    new AttributeGrant(
                        $rule,
                        $matcher,
                        $entries,
                        $attributes,
                    ),
                );

                $compiled = [
                    ...$compiled,
                    ...array_map(
                        static fn(AclRuleInterface $made): AclRuleInterface => $made->named($rule->name),
                        $grant->rules(),
                    ),
                ];
            }
        }

        return $compiled;
    }
}
