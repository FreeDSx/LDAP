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

namespace FreeDSx\Ldap\Operation\Request;

use DateTimeImmutable;
use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Asn1\Type\SetOfType;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;

use function array_values;

/**
 * FreeDSx-private extended op forwarding a replica's observed password-policy bind state to the primary.
 *
 * The primary unions the failure times and grace logins into the entry and, bounded by the observed success, derives
 * lockout itself; it carries nothing but bind state and cannot express any other modification.
 *
 * ForwardPasswordPolicyStateValue ::= SEQUENCE {
 *     entryUuid        OCTET STRING,
 *     failureTimes     SET OF OCTET STRING,
 *     lastSuccess      [0] OCTET STRING OPTIONAL,
 *     passwordVersion  [1] OCTET STRING OPTIONAL,
 *     graceUseTimes    [2] SET OF OCTET STRING OPTIONAL }
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ForwardPasswordPolicyStateRequest extends ExtendedRequest
{
    /**
     * @var list<DateTimeImmutable>
     */
    private array $failureTimes;

    /**
     * @var list<DateTimeImmutable>
     */
    private array $graceUseTimes;

    /**
     * @param list<DateTimeImmutable> $failureTimes Values the primary unions into the entry.
     * @param DateTimeImmutable|null $lastSuccess Latest observed successful bind, bounding which failures it clears.
     * @param DateTimeImmutable|null $passwordVersion The entry's pwdChangedTime the state was observed under, if any.
     * @param list<DateTimeImmutable> $graceUseTimes Grace logins the primary unions into the entry.
     */
    public function __construct(
        private readonly string $entryUuid,
        array $failureTimes = [],
        private readonly ?DateTimeImmutable $lastSuccess = null,
        private readonly ?DateTimeImmutable $passwordVersion = null,
        array $graceUseTimes = [],
    ) {
        $this->failureTimes = array_values($failureTimes);
        $this->graceUseTimes = array_values($graceUseTimes);
        parent::__construct(ExtendedRequest::OID_PPOLICY_STATE_FORWARD);
    }

    public function getEntryUuid(): string
    {
        return $this->entryUuid;
    }

    /**
     * @return list<DateTimeImmutable>
     */
    public function getFailureTimes(): array
    {
        return $this->failureTimes;
    }

    public function getLastSuccess(): ?DateTimeImmutable
    {
        return $this->lastSuccess;
    }

    public function getPasswordVersion(): ?DateTimeImmutable
    {
        return $this->passwordVersion;
    }

    /**
     * @return list<DateTimeImmutable>
     */
    public function getGraceUseTimes(): array
    {
        return $this->graceUseTimes;
    }

    public function toAsn1(): SequenceType
    {
        $sequence = Asn1::sequence(
            Asn1::octetString($this->entryUuid),
            self::setOfTimes($this->failureTimes),
        );

        if ($this->lastSuccess !== null) {
            $sequence->addChild(Asn1::context(
                0,
                Asn1::octetString(GeneralizedTime::formatWithFraction($this->lastSuccess)),
            ));
        }

        if ($this->passwordVersion !== null) {
            $sequence->addChild(Asn1::context(
                1,
                Asn1::octetString(GeneralizedTime::formatWithFraction($this->passwordVersion)),
            ));
        }

        if ($this->graceUseTimes !== []) {
            $sequence->addChild(Asn1::context(
                2,
                self::setOfTimes($this->graceUseTimes),
            ));
        }

        $this->requestValue = $sequence;

        return parent::toAsn1();
    }

    /**
     * @param list<DateTimeImmutable> $times
     */
    private static function setOfTimes(array $times): SetOfType
    {
        $values = [];
        foreach ($times as $time) {
            $values[] = Asn1::octetString(GeneralizedTime::formatWithFraction($time));
        }

        return SetOfType::fromChildren($values);
    }
}
