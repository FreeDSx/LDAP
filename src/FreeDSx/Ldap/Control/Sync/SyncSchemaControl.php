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

namespace FreeDSx\Ldap\Control\Sync;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\Control;

/**
 * Tells a provider which schema the replica applies entries under.
 *
 * SyncSchemaValue ::= SEQUENCE {
 *     fingerprint OCTET STRING }
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SyncSchemaControl extends Control
{
    public function __construct(private readonly string $fingerprint)
    {
        parent::__construct(
            self::OID_SYNC_SCHEMA,
            true,
        );
    }

    public function getFingerprint(): string
    {
        return $this->fingerprint;
    }

    public function toAsn1(): SequenceType
    {
        $this->controlValue = Asn1::sequence(Asn1::octetString($this->fingerprint));

        return parent::toAsn1();
    }
}
