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

namespace Tests\Support\FreeDSx\Ldap\Protocol;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Operation\Request\RequestInterface;

/**
 * Sends a simple bind whose version is an octet string: its envelope parses but its body does not.
 */
final readonly class MalformedBindRequest implements RequestInterface
{
    public function toAsn1(): AbstractType
    {
        return Asn1::application(
            0,
            Asn1::sequence(
                Asn1::octetString('3'),
                Asn1::octetString('cn=user,dc=foo,dc=bar'),
                Asn1::context(
                    0,
                    Asn1::octetString('12345'),
                ),
            ),
        );
    }
}
