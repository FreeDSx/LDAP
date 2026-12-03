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

namespace FreeDSx\Ldap\Control\Vlv;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\RuntimeException;

/**
 * Represents a VLV Request. draft-ietf-ldapext-ldapv3-vlv-09
 *
 * VirtualListViewRequest ::= SEQUENCE {
 *     beforeCount    INTEGER (0..maxInt),
 *     afterCount     INTEGER (0..maxInt),
 *     target       CHOICE {
 *         byOffset        [0] SEQUENCE {
 *             offset          INTEGER (1 .. maxInt),
 *             contentCount    INTEGER (0 .. maxInt) },
 *         greaterThanOrEqual [1] AssertionValue },
 *     contextID     OCTET STRING OPTIONAL }
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class VlvControl extends Control
{
    use VlvTrait;

    public function __construct(
        private int $before,
        private int $after,
        ?int $offset = null,
        ?int $count = null,
        private ?string $assertion = null,
        ?string $contextId = null,
    ) {
        $this->offset = $offset;
        $this->count = $count;
        $this->contextId = $contextId;
        parent::__construct(self::OID_VLV);
    }

    public function getAfter(): int
    {
        return $this->after;
    }

    public function setAfter(int $after): self
    {
        $this->after = $after;

        return $this;
    }

    public function getBefore(): int
    {
        return $this->before;
    }

    public function setBefore(int $before): self
    {
        $this->before = $before;

        return $this;
    }

    public function setCount(?int $count): self
    {
        $this->count = $count;

        return $this;
    }

    public function setContextId(?string $contextId): self
    {
        $this->contextId = $contextId;

        return $this;
    }

    public function setOffset(?int $offset): self
    {
        $this->offset = $offset;

        return $this;
    }

    /**
     * The value compared against the primary sort key to find the target entry, in place of an offset.
     */
    public function getAssertion(): ?string
    {
        return $this->assertion;
    }

    public function setAssertion(?string $assertion): self
    {
        $this->assertion = $assertion;

        return $this;
    }

    /**
     * @throws EncoderException
     * @throws RuntimeException
     */
    public function toAsn1(): SequenceType
    {
        $this->controlValue = Asn1::sequence(
            Asn1::integer($this->before),
            Asn1::integer($this->after),
            $this->target(),
        );
        if ($this->contextId !== null) {
            $this->controlValue->addChild(Asn1::octetString($this->contextId));
        }

        return parent::toAsn1();
    }

    /**
     * @return AbstractType<mixed>
     * @throws RuntimeException
     */
    private function target(): AbstractType
    {
        if ($this->assertion !== null) {
            return Asn1::context(
                tagNumber: 1,
                type: Asn1::octetString($this->assertion),
            );
        }
        if ($this->count === null || $this->offset === null) {
            throw new RuntimeException('You must specify an assertion value or offset and count for a VLV request.');
        }

        return Asn1::context(
            tagNumber: 0,
            type: Asn1::sequence(
                Asn1::integer($this->offset),
                Asn1::integer($this->count),
            ),
        );
    }
}
