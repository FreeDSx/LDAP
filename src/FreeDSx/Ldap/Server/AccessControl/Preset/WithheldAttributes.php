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

namespace FreeDSx\Ldap\Server\AccessControl\Preset;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;

use function array_values;

/**
 * Withholds the attributes from a subject on every entry, in reads, filters and sort keys alike.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WithheldAttributes implements AclPresetInterface
{
    /**
     * @var list<string>
     */
    private array $attributes;

    public function __construct(
        private SubjectMatcherInterface $subject,
        string $attribute,
        string ...$attributes,
    ) {
        $this->attributes = [$attribute, ...array_values($attributes)];
    }

    /**
     * @throws InvalidArgumentException when the subject needs an entry to match, as Subject::self() does
     */
    public function applyTo(AclRules $rules): AclRules
    {
        return $rules->prepend(
            AttributeRule::deny(
                $this->subject,
                new AnyTargetMatcher(),
                ...$this->attributes,
            )->forRead(),
            FilterAccessRule::deny(
                $this->subject,
                ...$this->attributes,
            ),
        );
    }
}
