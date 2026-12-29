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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;

use function array_values;
use function sprintf;

/**
 * An access rule to store in the directory.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AccessRule
{
    /**
     * @var list<RuleSubject>
     */
    private array $subjects = [];

    /**
     * @var list<AccessTarget>
     */
    private array $targets = [];

    /**
     * @var list<string>
     */
    private array $attributes = [];

    /**
     * @var list<string>
     */
    private array $oids = [];

    private ?string $description = null;

    /**
     * @param list<AccessRight> $rights
     * @param list<AccessPreset> $presets
     */
    private function __construct(
        private readonly string $name,
        private readonly int $order,
        private readonly Effect $effect,
        private readonly array $rights = [],
        private readonly array $presets = [],
    ) {}

    /**
     * @param int $order The lowest is checked first, and a deny ahead of an allow of the same order.
     * @param list<AccessRight> $rights
     */
    public static function allow(
        string $name,
        int $order,
        array $rights,
    ): self {
        return new self(
            $name,
            $order,
            Effect::Allow,
            $rights,
        );
    }

    /**
     * @param int $order The lowest is checked first, and a deny ahead of an allow of the same order.
     * @param list<AccessRight> $rights
     */
    public static function deny(
        string $name,
        int $order,
        array $rights,
    ): self {
        return new self(
            $name,
            $order,
            Effect::Deny,
            $rights,
        );
    }

    /**
     * Allows what each preset stands for.
     *
     * @param int $order The lowest is checked first, and a deny ahead of an allow of the same order.
     * @param list<AccessPreset> $presets
     */
    public static function preset(
        string $name,
        int $order,
        array $presets,
    ): self {
        return new self(
            $name,
            $order,
            Effect::Allow,
            presets: $presets,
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
     * Adds the entries it covers.
     */
    public function on(AccessTarget ...$targets): self
    {
        $rule = clone $this;
        $rule->targets = [
            ...$rule->targets,
            ...array_values($targets),
        ];

        return $rule;
    }

    /**
     * Adds the attributes it covers, where "*" is every one.
     */
    public function forAttributes(string ...$attributes): self
    {
        $rule = clone $this;
        $rule->attributes = [
            ...$rule->attributes,
            ...array_values($attributes),
        ];

        return $rule;
    }

    /**
     * Adds the controls or extended operations it covers.
     */
    public function forOids(string ...$oids): self
    {
        $rule = clone $this;
        $rule->oids = [
            ...$rule->oids,
            ...array_values($oids),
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
     * @throws InvalidArgumentException when a part is missing, malformed, or does not go with the others
     */
    public function toEntry(): Entry
    {
        return AccessRuleEntry::build($this->toStored());
    }

    /**
     * @internal
     *
     * @throws InvalidArgumentException when a part is missing, malformed, or does not go with the others
     */
    public function toStored(): StoredAccessRule
    {
        $this->assertText();

        try {
            return new StoredAccessRule(
                $this->name,
                $this->order,
                $this->effect,
                $this->subjects,
                $this->scope(),
                $this->description,
            );
        } catch (InvalidArgumentException $e) {
            throw new InvalidArgumentException(
                sprintf(
                    'The access rule "%s" cannot be used: %s',
                    $this->name,
                    $e->getMessage(),
                ),
                previous: $e,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertText(): void
    {
        if (!Text::isUtf8($this->name)) {
            throw new InvalidArgumentException('The name of an access rule must be UTF-8.');
        }
        if ($this->description === '' || !Text::isUtf8($this->description ?? '')) {
            throw new InvalidArgumentException(sprintf(
                'The description of the access rule "%s" must be UTF-8 and not empty.',
                $this->name,
            ));
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function scope(): AccessScope|PresetScope
    {
        if ($this->presets === []) {
            return new AccessScope(
                $this->rights,
                $this->targets,
                $this->attributes,
                $this->oids,
            );
        }
        if ($this->attributes !== [] || $this->oids !== []) {
            throw new InvalidArgumentException('A preset cannot be limited to attributes or OIDs.');
        }

        return new PresetScope(
            $this->presets,
            $this->targets,
        );
    }
}
