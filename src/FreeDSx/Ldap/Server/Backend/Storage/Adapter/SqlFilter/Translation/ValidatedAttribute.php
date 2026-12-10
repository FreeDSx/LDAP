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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\InvalidAttributeException;

/**
 * A validated RFC 4512 attribute description paired with its lowercased base name and option flag.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ValidatedAttribute
{
    private function __construct(
        public string $raw,
        public string $name,
        public bool $hasOption,
    ) {}

    /**
     * Validates an RFC 4512 attribute description and splits out its normalized base name and option flag.
     *
     * @throws InvalidAttributeException
     */
    public static function from(string $raw): self
    {
        return new self(
            $raw,
            SqlFilterUtility::validateAttribute($raw),
            SqlFilterUtility::hasOption($raw),
        );
    }
}
