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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Schema;

use function sprintf;

/**
 * The set brings no matching rule that the server does not implement itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerMatchingRulesCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->set->definitions->getMatchingRules() as $rule) {
            if (self::isShipped($rule, $checked->shipped)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The matching rule "%s" cannot be added; only the rules of the server can be used.',
                $rule->primaryName(),
            ));
        }
    }

    private static function isShipped(
        MatchingRule $rule,
        Schema $shipped,
    ): bool {
        $own = $shipped->getMatchingRule($rule->oid);

        return $own !== null
            && $own->comparator::class === $rule->comparator::class;
    }
}
