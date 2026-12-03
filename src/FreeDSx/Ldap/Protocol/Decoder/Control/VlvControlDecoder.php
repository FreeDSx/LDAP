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

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\IncompleteType;
use FreeDSx\Asn1\Type\IntegerType;
use FreeDSx\Asn1\Type\OctetStringType;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;

use function count;

/**
 * Decodes a virtual list view request control (draft-ietf-ldapext-ldapv3-vlv-09).
 *
 * @extends EncodedValueControlDecoder<VlvControl>
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvControlDecoder extends EncodedValueControlDecoder
{
    private const MALFORMED = 'The VLV request value contains an unexpected ASN1 type.';

    private const TAG_BY_OFFSET = 0;

    private const TAG_GREATER_THAN_OR_EQUAL = 1;

    protected function decodeValue(
        AbstractType $value,
        DecodeContext $context,
    ): VlvControl {
        if (!$value instanceof SequenceType || count($value) < 3) {
            throw new ProtocolException(self::MALFORMED);
        }
        $control = new VlvControl(
            before: $this->integerField(
                $value->getChild(0),
                'VLV request before count',
            ),
            after: $this->integerField(
                $value->getChild(1),
                'VLV request after count',
            ),
            contextId: $this->contextIdOf($value->getChild(3)),
        );

        return $this->withTarget(
            $control,
            $value->getChild(2),
            $context,
        );
    }

    /**
     * @param AbstractType<mixed>|null $target
     * @throws ProtocolException
     * @throws EncoderException
     */
    private function withTarget(
        VlvControl $control,
        ?AbstractType $target,
        DecodeContext $context,
    ): VlvControl {
        if (!$target instanceof IncompleteType || $target->getTagClass() !== AbstractType::TAG_CLASS_CONTEXT_SPECIFIC) {
            throw new ProtocolException(self::MALFORMED);
        }

        return match ($target->getTagNumber()) {
            self::TAG_BY_OFFSET => $this->withOffset(
                $control,
                $target,
                $context,
            ),
            self::TAG_GREATER_THAN_OR_EQUAL => $this->withAssertion(
                $control,
                $target,
            ),
            default => throw new ProtocolException(self::MALFORMED),
        };
    }

    /**
     * @throws ProtocolException
     * @throws EncoderException
     */
    private function withOffset(
        VlvControl $control,
        IncompleteType $target,
        DecodeContext $context,
    ): VlvControl {
        if (!$target->getIsConstructed()) {
            throw new ProtocolException(self::MALFORMED);
        }
        $byOffset = $context->complete(
            $target,
            AbstractType::TAG_TYPE_SEQUENCE,
        );
        if (count($byOffset) < 2) {
            throw new ProtocolException(self::MALFORMED);
        }

        return $control
            ->setOffset($this->integerField(
                $byOffset->getChild(0),
                'VLV request offset',
            ))
            ->setCount($this->integerField(
                $byOffset->getChild(1),
                'VLV request content count',
            ));
    }

    /**
     * An AssertionValue is an OCTET STRING, which LDAP encodes in the primitive form only (RFC 4511 §5.1).
     *
     * @throws ProtocolException
     */
    private function withAssertion(
        VlvControl $control,
        IncompleteType $target,
    ): VlvControl {
        if ($target->getIsConstructed()) {
            throw new ProtocolException(self::MALFORMED);
        }

        return $control->setAssertion($target->getValue());
    }

    /**
     * @param AbstractType<mixed>|null $type
     * @throws ProtocolException
     */
    private function integerField(
        ?AbstractType $type,
        string $field,
    ): int {
        if (!$type instanceof IntegerType) {
            throw new ProtocolException(self::MALFORMED);
        }

        return $this->integerOf(
            $type,
            $field,
        );
    }

    /**
     * A trailing element that is not an OCTET STRING is an extension to ignore (RFC 4511 §4 and §4.1.11).
     *
     * @param AbstractType<mixed>|null $type
     * @throws ProtocolException
     */
    private function contextIdOf(?AbstractType $type): ?string
    {
        if (!$type instanceof OctetStringType || $type->getTagClass() !== AbstractType::TAG_CLASS_UNIVERSAL) {
            return null;
        }
        // LDAP encodes an OCTET STRING in the primitive form only (RFC 4511 §5.1).
        if ($type->getIsConstructed()) {
            throw new ProtocolException(self::MALFORMED);
        }

        return $type->getValue();
    }
}
