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

use FreeDSx\Ldap\Schema\Matching\CaseIgnoreListTrait;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\StringPrep;

/**
 * A list substring assertion whose fragments are prepared once and matched per line without spanning separators.
 */
final readonly class CaseIgnoreListSubstring implements PreparedSubstringInterface
{
    use CaseIgnoreListTrait;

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
        return self::linesMatch(
            $this->preparedLines(
                $this->prep,
                $value,
            ),
            $this->initial,
            $this->any,
            $this->final,
        );
    }
}
