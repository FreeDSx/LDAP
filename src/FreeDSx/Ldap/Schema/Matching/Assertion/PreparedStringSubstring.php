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

namespace FreeDSx\Ldap\Schema\Matching\Assertion;

use FreeDSx\Ldap\Schema\Matching\FragmentMatchingTrait;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\StringPrep;

/**
 * A substring assertion whose fragments are prepared once, matched byte-exact against each prepared value.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PreparedStringSubstring implements PreparedSubstringInterface
{
    use FragmentMatchingTrait;

    /**
     * @param list<string> $any
     */
    public function __construct(
        private StringPrep $prep,
        private ?string $initial,
        private array $any,
        private ?string $final,
    ) {}

    public function matches(string $value): bool
    {
        return self::fragmentsMatch(
            $this->prep->prepareForEquality($value),
            $this->initial,
            $this->any,
            $this->final,
        );
    }
}
