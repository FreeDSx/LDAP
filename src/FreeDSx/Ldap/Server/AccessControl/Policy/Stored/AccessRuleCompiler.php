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
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatchers;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;

use function array_map;
use function array_merge;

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
     * @param list<StoredAccessRule> $rules In the order they are evaluated.
     *
     * @return list<AclRuleInterface>
     */
    public function compile(array $rules): array
    {
        $matchers = new SubjectMatchers();
        $compiled = [];

        foreach ($rules as $rule) {
            foreach ($rule->scope->grants() as $scope) {
                $compiled[] = array_map(
                    static fn(AclRuleInterface $made): AclRuleInterface => $made->named($rule->name),
                    $this->compileScope(
                        $rule,
                        $scope,
                        $matchers,
                    ),
                );
            }
        }

        return array_merge(...$compiled);
    }

    /**
     * @return list<AclRuleInterface>
     */
    private function compileScope(
        StoredAccessRule $rule,
        AccessScope $scope,
        SubjectMatchers $matchers,
    ): array {
        $attributes = CoveredAttributes::of(
            $scope,
            $this->schema,
        );
        $compiled = [];

        foreach ($rule->subjects as $subject) {
            $matcher = $matchers->for($subject);
            $entries = new GrantedEntries(
                $rule->effect,
                $scope,
                $subject->getKind(),
            );
            $grant = new CompiledGrant(
                $rule->effect,
                $scope,
                $matcher,
                $entries,
                new AttributeGrant(
                    $rule->effect,
                    $scope,
                    $matcher,
                    $entries,
                    $attributes,
                ),
            );
            $compiled[] = $grant->rules();
        }

        return array_merge(...$compiled);
    }
}
