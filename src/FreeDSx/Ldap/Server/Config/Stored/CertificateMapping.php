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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Exception\InvalidArgumentException;

use function str_contains;

/**
 * Finds the entry a client certificate logs in to by a name it holds and the attribute holding the same value.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class CertificateMapping
{
    /**
     * @throws InvalidArgumentException when the attribute is malformed or carries options
     */
    public function __construct(
        private CertificateName $name,
        private string $attribute,
    ) {
        if (!Attribute::isValidDescription($attribute) || str_contains($attribute, ';')) {
            throw new InvalidArgumentException('A certificate name can only be mapped to an attribute without options.');
        }
    }

    public function getName(): CertificateName
    {
        return $this->name;
    }

    public function getAttribute(): string
    {
        return $this->attribute;
    }
}
