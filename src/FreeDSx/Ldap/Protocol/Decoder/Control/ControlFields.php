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

namespace FreeDSx\Ldap\Protocol\Decoder\Control;

use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\BooleanType;
use FreeDSx\Asn1\Type\OctetStringType;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\ProtocolException;

/**
 * The type, criticality and raw value that every received control carries (RFC 4511 4.1.11).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ControlFields
{
    public function __construct(
        public string $oid,
        public bool $criticality,
        public ?string $value,
    ) {}

    /**
     * @throws ProtocolException when the control has no type OID, or a criticality or value repeats or is out of order.
     */
    public static function of(SequenceType $control): self
    {
        $oid = $control->getChild(0);

        if (!($oid instanceof OctetStringType && $oid->getTagClass() === AbstractType::TAG_CLASS_UNIVERSAL)) {
            throw new ProtocolException('The received control is malformed. The control type OID is missing.');
        }
        [$criticality, $value] = self::criticalityAndValue($control);

        return new self(
            $oid->getValue(),
            $criticality,
            $value,
        );
    }

    /**
     * Sets the received fields on a control decoded from its value.
     *
     * @template T of Control
     * @param T $control
     * @return T
     */
    public function applyTo(Control $control): Control
    {
        $control->setTypeOid($this->oid);
        $control->setCriticality($this->criticality);
        $control->setValue($this->value);

        return $control;
    }

    /**
     * Reads the criticality and value after the type OID, each at most once and in that order.
     *
     * @return array{bool, ?string}
     * @throws ProtocolException
     */
    private static function criticalityAndValue(SequenceType $control): array
    {
        $criticality = null;
        $value = null;

        // RFC 4511 4.1.11 orders the fields, and does not forbid criticality on a response control.
        foreach ($control->getChildren() as $i => $child) {
            if ($i === 0 || $child->getTagClass() !== AbstractType::TAG_CLASS_UNIVERSAL) {
                continue;
            }

            if ($child instanceof BooleanType && $criticality === null && $value === null) {
                $criticality = $child->getValue();
            } elseif ($child instanceof OctetStringType && $value === null) {
                $value = $child->getValue();
            } elseif ($child instanceof BooleanType || $child instanceof OctetStringType) {
                throw new ProtocolException('The received control is malformed. A criticality or value repeats or is out of order.');
            }
        }

        return [
            $criticality ?? false,
            $value,
        ];
    }
}
