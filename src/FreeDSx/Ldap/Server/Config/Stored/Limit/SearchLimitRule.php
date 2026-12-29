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

namespace FreeDSx\Ldap\Server\Config\Stored\Limit;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleText;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleEntry;
use FreeDSx\Ldap\Server\SearchLimits;

use function array_values;
use function sprintf;

/**
 * Gives some identities search limits of their own.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SearchLimitRule
{
    /**
     * @var list<RuleSubject>
     */
    private array $subjects = [];

    private ?string $description = null;

    private function __construct(
        private readonly string $name,
        private readonly int $order,
        private readonly SearchLimits $limits,
    ) {}

    /**
     * @param int $order The lowest is checked first.
     * @param SearchLimits $limits Each one left out keeps the server-wide value.
     */
    public static function for(
        string $name,
        int $order,
        SearchLimits $limits,
    ): self {
        return new self(
            $name,
            $order,
            $limits,
        );
    }

    /**
     * Adds who it is for.
     */
    public function to(RuleSubject ...$subjects): self
    {
        $rule = clone $this;
        $rule->subjects = [
            ...$rule->subjects,
            ...array_values($subjects),
        ];

        return $rule;
    }

    /**
     * Says why it exists.
     */
    public function describedAs(string $description): self
    {
        $rule = clone $this;
        $rule->description = $description;

        return $rule;
    }

    /**
     * The entry to add to the directory for it.
     *
     * @throws InvalidArgumentException when a part is missing or malformed
     */
    public function toEntry(): Entry
    {
        return LimitRuleEntry::build($this->toStored());
    }

    /**
     * @internal
     *
     * @throws InvalidArgumentException when a part is missing or malformed
     */
    public function toStored(): StoredSearchLimitRule
    {
        RuleText::assertUsable(
            $this->name,
            $this->description,
        );

        try {
            return new StoredSearchLimitRule(
                $this->name,
                $this->order,
                $this->subjects,
                $this->limits,
                $this->description,
            );
        } catch (InvalidArgumentException $e) {
            throw new InvalidArgumentException(
                sprintf(
                    'The search limit rule "%s" cannot be used: %s',
                    $this->name,
                    $e->getMessage(),
                ),
                previous: $e,
            );
        }
    }
}
