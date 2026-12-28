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

use function array_fill;

/**
 * Sends an entry of many attributes without values to take far more memory decoded than it does encoded.
 */
final readonly class ValuelessAttributesRequest implements RequestInterface
{
    private const ATTRIBUTES = 33_000;

    public function __construct(private int $operationTag) {}

    public function toAsn1(): AbstractType
    {
        return Asn1::application(
            $this->operationTag,
            Asn1::sequence(
                Asn1::octetString('dc=foo,dc=bar'),
                Asn1::sequence(...array_fill(
                    0,
                    self::ATTRIBUTES,
                    Asn1::sequence(
                        Asn1::octetString('a'),
                        Asn1::set(),
                    ),
                )),
            ),
        );
    }
}
