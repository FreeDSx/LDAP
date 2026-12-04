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
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\Control;

/**
 * Sends a control whose fields after the type OID are encoded as given, whatever their order or number.
 */
final class EncodedFieldsControl extends Control
{
    /**
     * @var list<AbstractType<mixed>>
     */
    private readonly array $fields;

    /**
     * @param AbstractType<mixed> ...$fields
     */
    public function __construct(
        string $oid,
        AbstractType ...$fields,
    ) {
        parent::__construct($oid);
        $this->fields = array_values($fields);
    }

    public function toAsn1(): SequenceType
    {
        return Asn1::sequence(
            Asn1::octetString($this->getTypeOid()),
            ...$this->fields,
        );
    }
}
