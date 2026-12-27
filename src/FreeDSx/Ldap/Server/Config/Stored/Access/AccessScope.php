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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Validation\Syntax\OidSyntaxValidator;

use function array_diff;
use function array_values;
use function implode;
use function in_array;
use function sprintf;

/**
 * The rights of a stored access rule and what they reach.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessScope
{
    /**
     * Stands for every attribute in a deny and every unprotected one in an allow.
     */
    public const EVERY_ATTRIBUTE = '*';

    /**
     * @param list<AccessRight> $rights
     * @param list<AccessTarget> $targets
     * @param list<string> $attributes
     * @param list<string> $oids The controls or extended operations covered.
     *
     * @throws InvalidArgumentException when a part is missing, malformed, or does not apply to every right
     */
    public function __construct(
        public array $rights,
        public array $targets = [],
        public array $attributes = [],
        public array $oids = [],
    ) {
        if ($rights === []) {
            throw new InvalidArgumentException('A rule must hold at least one right or preset.');
        }

        foreach ($rights as $right) {
            $this->assertSharesTheRule($right);
            $this->assertTargetsFit($right);
            $this->assertAttributesFit($right);
            $this->assertOidsFit($right);
        }

        $this->assertAttributesAreNames();
        $this->assertEveryAttributeIsTaken();
    }

    /**
     * Itself as the only grant.
     *
     * @return list<AccessScope>
     */
    public function grants(): array
    {
        return [$this];
    }

    public function coversEveryAttribute(): bool
    {
        return in_array(
            self::EVERY_ATTRIBUTE,
            $this->attributes,
            true,
        );
    }

    /**
     * @return list<string>
     */
    public function namedAttributes(): array
    {
        return array_values(array_diff(
            $this->attributes,
            [self::EVERY_ATTRIBUTE],
        ));
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertSharesTheRule(AccessRight $right): void
    {
        foreach ($this->rights as $other) {
            if (!$right->mayShareARuleWith($other)) {
                throw new InvalidArgumentException(sprintf(
                    'The rights "%s" and "%s" cannot share a rule.',
                    $right->value,
                    $other->value,
                ));
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertTargetsFit(AccessRight $right): void
    {
        if ($right->takesTarget() === ($this->targets !== [])) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            $right->takesTarget()
                ? 'The right "%s" needs the entries it covers.'
                : 'The right "%s" cannot be limited to entries.',
            $right->value,
        ));
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertAttributesFit(AccessRight $right): void
    {
        if ($right->takesAttributes() && $this->attributes === []) {
            throw new InvalidArgumentException(sprintf(
                'The right "%s" needs the attributes it covers.',
                $right->value,
            ));
        }
        if (!$right->takesAttributes() && $this->namedAttributes() !== []) {
            throw new InvalidArgumentException(sprintf(
                'The right "%s" cannot be limited to attributes.',
                $right->value,
            ));
        }
        if ($right === AccessRight::ReadConfidential && $this->coversEveryAttribute()) {
            throw new InvalidArgumentException(sprintf(
                'The right "%s" needs each attribute named.',
                $right->value,
            ));
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertOidsFit(AccessRight $right): void
    {
        if ($right->takesOids() !== ($this->oids !== [])) {
            throw new InvalidArgumentException(sprintf(
                $right->takesOids()
                    ? 'The right "%s" needs the OIDs it covers.'
                    : 'The right "%s" cannot be limited to OIDs.',
                $right->value,
            ));
        }

        foreach ($this->oids as $oid) {
            if (!in_array($oid, $right->oids(), true)) {
                throw new InvalidArgumentException(sprintf(
                    'The right "%s" only covers the OIDs %s.',
                    $right->value,
                    implode(
                        ', ',
                        $right->oids(),
                    ),
                ));
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertAttributesAreNames(): void
    {
        $names = new OidSyntaxValidator();

        foreach ($this->namedAttributes() as $attribute) {
            if (!$names->isValid($attribute)) {
                throw new InvalidArgumentException(
                    'An attribute a rule covers must be "*" or the name of an attribute without options.',
                );
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertEveryAttributeIsTaken(): void
    {
        if ($this->attributes === []) {
            return;
        }

        foreach ($this->rights as $right) {
            if ($right->takesAttributes()) {
                return;
            }
        }

        throw new InvalidArgumentException('None of the rights covers attributes.');
    }
}
