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

namespace FreeDSx\Ldap\Server\Config\Stored\Rule;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Text;

use function sprintf;

/**
 * Checks the name and description a configured rule is given.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleText
{
    /**
     * @throws InvalidArgumentException when either is not UTF-8, or the description is empty
     */
    public static function assertUsable(
        string $name,
        ?string $description,
    ): void {
        if (!Text::isUtf8($name)) {
            throw new InvalidArgumentException('The name of a rule must be UTF-8.');
        }
        if ($description === '' || !Text::isUtf8($description ?? '')) {
            throw new InvalidArgumentException(sprintf(
                'The description of the rule "%s" must be UTF-8 and not empty.',
                $name,
            ));
        }
    }
}
