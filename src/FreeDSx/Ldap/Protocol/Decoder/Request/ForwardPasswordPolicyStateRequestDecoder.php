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

namespace FreeDSx\Ldap\Protocol\Decoder\Request;

use DateTimeImmutable;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\IncompleteType;
use FreeDSx\Asn1\Type\OctetStringType;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Asn1\Type\SetType;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Validation\Syntax\UuidSyntaxValidator;
use Throwable;

use function array_slice;
use function count;
use function is_string;

/**
 * Decodes a replica's forwarded password policy state from its value.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForwardPasswordPolicyStateRequestDecoder extends ExtendedRequestValueDecoder
{
    private const MALFORMED = 'The password policy forward request is malformed.';

    private const TAG_LAST_SUCCESS = 0;

    private const TAG_PASSWORD_VERSION = 1;

    private const TAG_GRACE_USE_TIMES = 2;

    public function __construct(private UuidSyntaxValidator $uuids) {}

    public function decode(
        ?string $value,
        DecodeContext $context,
    ): ForwardPasswordPolicyStateRequest {
        $request = $this->decodeValue(
            $value,
            $context,
        );
        $childCount = $request instanceof SequenceType
            ? count($request->getChildren())
            : 0;
        if (!($request instanceof SequenceType) || $childCount < 2 || $childCount > 5) {
            throw new ProtocolException(self::MALFORMED);
        }

        $entryUuid = $request->getChild(0);
        $failureTimes = $request->getChild(1);
        if (!($entryUuid instanceof OctetStringType && $failureTimes instanceof SetType)) {
            throw new ProtocolException(self::MALFORMED);
        }
        if (!$this->uuids->isValid($entryUuid->getValue())) {
            throw new ProtocolException('The password policy forward request has an invalid entry UUID.');
        }

        $optional = $this->optionalComponents(
            array_slice(
                $request->getChildren(),
                2,
            ),
            $context,
        );

        return new ForwardPasswordPolicyStateRequest(
            $entryUuid->getValue(),
            $this->times($failureTimes),
            $this->optionalTime(
                $optional,
                self::TAG_LAST_SUCCESS,
            ),
            $this->optionalTime(
                $optional,
                self::TAG_PASSWORD_VERSION,
            ),
            $this->optionalTimes(
                $optional,
                self::TAG_GRACE_USE_TIMES,
            ),
        );
    }

    /**
     * @return list<DateTimeImmutable>
     * @throws ProtocolException
     */
    private function times(SetType $times): array
    {
        $values = [];

        foreach ($times->getChildren() as $value) {
            if (!$value instanceof OctetStringType) {
                throw new ProtocolException(self::MALFORMED);
            }

            $values[] = $this->time($value->getValue());
        }

        return $values;
    }

    /**
     * @param array<AbstractType<mixed>> $components
     * @return array<int, AbstractType<mixed>>
     * @throws EncoderException
     * @throws ProtocolException
     */
    private function optionalComponents(
        array $components,
        DecodeContext $context,
    ): array {
        $completed = [];
        $previous = -1;

        foreach ($components as $component) {
            $tag = $this->optionalTagOf(
                $component,
                $previous,
            );
            $completed[$tag] = $this->completed(
                $component,
                $tag,
                $context,
            );
            $previous = $tag;
        }

        return $completed;
    }

    /**
     * @param AbstractType<mixed> $component
     * @throws ProtocolException when the component is not a known optional one following $previous.
     */
    private function optionalTagOf(
        AbstractType $component,
        int $previous,
    ): int {
        $tag = $component->getTagNumber();

        if ($component->getTagClass() !== AbstractType::TAG_CLASS_CONTEXT_SPECIFIC) {
            throw new ProtocolException(self::MALFORMED);
        }
        if (!is_int($tag) || $tag <= $previous || $tag > self::TAG_GRACE_USE_TIMES) {
            throw new ProtocolException(self::MALFORMED);
        }

        return $tag;
    }

    /**
     * @param AbstractType<mixed> $component
     * @return AbstractType<mixed>
     * @throws EncoderException
     */
    private function completed(
        AbstractType $component,
        int $tag,
        DecodeContext $context,
    ): AbstractType {
        if (!$component instanceof IncompleteType) {
            return $component;
        }

        return $context->complete(
            $component,
            $tag === self::TAG_GRACE_USE_TIMES
                ? AbstractType::TAG_TYPE_SET
                : AbstractType::TAG_TYPE_OCTET_STRING,
        );
    }

    /**
     * @param array<int, AbstractType<mixed>> $optional
     * @throws ProtocolException
     */
    private function optionalTime(
        array $optional,
        int $tag,
    ): ?DateTimeImmutable {
        $component = $optional[$tag] ?? null;

        return $component === null
            ? null
            : $this->time($component->getValue());
    }

    /**
     * @param array<int, AbstractType<mixed>> $optional
     * @return list<DateTimeImmutable>
     * @throws ProtocolException
     */
    private function optionalTimes(
        array $optional,
        int $tag,
    ): array {
        $component = $optional[$tag] ?? null;

        if ($component === null) {
            return [];
        }
        if (!$component instanceof SetType) {
            throw new ProtocolException(self::MALFORMED);
        }

        return $this->times($component);
    }

    /**
     * @throws ProtocolException
     */
    private function time(mixed $value): DateTimeImmutable
    {
        if (!is_string($value)) {
            throw new ProtocolException('The password policy forward request has an invalid time value.');
        }

        try {
            return GeneralizedTime::parse($value);
        } catch (Throwable) {
            throw new ProtocolException('The password policy forward request has an invalid time value.');
        }
    }
}
